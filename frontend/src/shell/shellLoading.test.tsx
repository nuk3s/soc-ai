// The shell stands from the first paint and states nothing it has not read
// (review 2026-12-06, shell-w2 and decide-w13).
//
// - The top bar crumb read the raw id "01M35RHYHYZSHCK4WDZJ798FET" and then
//   the name a moment later. It now shows a dim bar of fixed width until the
//   page reports its name. The id stays in the hover text, and a page that
//   reports no name keeps the id.
// - The account block read "analyst / analyst" and then "anonymous /
//   Anonymous session". It now shows dim bars until /me answers.
// - The Ask soc-ai button was missing until /about answered. A dim bar of its
//   size now holds its place.
import { act, render, screen, waitFor } from '@testing-library/react';
import { useEffect, useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getWorkspaces: vi.fn(),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
  getMe: vi.fn(),
  getAbout: vi.fn(),
}));

import { ObjectSkeleton } from '../components/States';
import { AskSocAiButton } from '../components/AskPanel';
import { getAbout, getHealth, getMe, getNotifications, getWorkspaces } from '../lib/api';
import { ChatProvider } from '../lib/chatScope';
import type { AboutInfo, Me } from '../lib/types';
import { ShellProvider, useShell } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

const ID = '01M35RHYHYZSHCK4WDZJ798FET';
const NAME = 'Security Onion - SOC Login Failure';

/** A page with a skeleton until `loaded`, then its record. `name` null is a
 *  page that reports no name. */
function Page({ loaded, name }: { loaded: boolean; name: string | null }) {
  const { setCrumbName } = useShell();
  useEffect(() => {
    if (!loaded || !name) return;
    setCrumbName({ key: ID, name, title: ID });
    return () => setCrumbName(null);
  }, [loaded, name, setCrumbName]);
  return loaded ? <div data-testid="record" /> : <ObjectSkeleton label="Loading investigation" back={false} />;
}

let load: () => void = () => {};
function Harness({ name, path = `/hosts/${ID}` }: { name: string | null; path?: string }) {
  const [loaded, setLoaded] = useState(false);
  load = () => setLoaded(true);
  return (
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Topbar />
        <Page loaded={loaded} name={name} />
      </ShellProvider>
    </MemoryRouter>
  );
}

const crumb2 = () => screen.getByTestId('topbar-crumb2');

beforeEach(() => {
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
    so: { ok: true, detail: 'ok' },
    pcap: null,
  });
});

describe('the record of the top bar crumb', () => {
  it('is a dim bar while the page loads, then the name, and never the raw id', async () => {
    render(<Harness name={NAME} />);
    expect(crumb2()).toHaveAttribute('data-state', 'waits');
    expect(crumb2().textContent).not.toContain(ID);
    expect(crumb2()).toHaveAttribute('title', ID);
    expect(crumb2().querySelector('[data-skeleton-bar]')).not.toBeNull();
    await act(async () => load());
    await waitFor(() => expect(crumb2().textContent).toBe(NAME));
    expect(crumb2()).not.toHaveAttribute('data-state');
    expect(crumb2()).toHaveAttribute('title', ID);
  });

  it('NEGATIVE CONTROL: a page that reports no name keeps the id once it loads', async () => {
    render(<Harness name={null} />);
    expect(crumb2()).toHaveAttribute('data-state', 'waits');
    await act(async () => load());
    await waitFor(() => expect(crumb2().textContent).toBe(ID));
    expect(crumb2()).not.toHaveAttribute('data-state');
  });

  it('NEGATIVE CONTROL: a lead takes its name from the route and shows it at once', () => {
    render(<Harness name={null} path="/leads/23" />);
    expect(crumb2().textContent).toBe('Lead 23');
    expect(crumb2()).not.toHaveAttribute('data-state');
  });
});

const ME: Me = { username: 'anonymous', role: 'admin', status: '', signed_in: false } as Me;
const ABOUT = { version: '1.6.0', general_chat_enabled: true } as AboutInfo;

function deferred<T>() {
  let resolve: (v: T) => void = () => {};
  let reject: (e: unknown) => void = () => {};
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const sidebar = () =>
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <Sidebar />
      </ShellProvider>
    </MemoryRouter>,
  );

describe('the account block of the sidebar', () => {
  it('states no name until /me answers, then the session', async () => {
    const me = deferred<Me>();
    vi.mocked(getMe).mockReturnValue(me.promise);
    vi.mocked(getAbout).mockReturnValue(new Promise(() => {}));
    sidebar();
    expect(screen.getByTestId('account-pending')).toBeInTheDocument();
    expect(screen.queryByText('analyst')).toBeNull();
    expect(screen.queryByRole('button', { name: /Account menu/ })).toBeNull();
    // The version line holds its place too.
    expect(screen.getByTestId('about-pending')).toBeInTheDocument();
    await act(async () => me.resolve(ME));
    expect(await screen.findByText('Anonymous session')).toBeInTheDocument();
    expect(screen.queryByTestId('account-pending')).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed /me keeps the menu reachable with the old placeholder', async () => {
    vi.mocked(getMe).mockRejectedValue(new Error('down'));
    vi.mocked(getAbout).mockRejectedValue(new Error('down'));
    sidebar();
    expect(await screen.findByRole('button', { name: /Account menu/ })).toBeInTheDocument();
    expect(screen.queryByTestId('account-pending')).toBeNull();
    // A failed /about takes the version line away.
    await waitFor(() => expect(screen.queryByTestId('about-pending')).toBeNull());
  });
});

describe('the Ask soc-ai button', () => {
  const bar = (aboutReady: boolean) =>
    render(
      <MemoryRouter>
        <ShellProvider>
          <ChatProvider aboutReady={aboutReady}>
            <AskSocAiButton />
          </ChatProvider>
        </ShellProvider>
      </MemoryRouter>,
    );

  it('holds its place with a dim bar until /about answers, then shows its words', async () => {
    const about = deferred<AboutInfo>();
    vi.mocked(getAbout).mockReturnValue(about.promise);
    bar(true);
    const pending = screen.getByTestId('ask-pending');
    expect(pending.querySelector('[data-skeleton-bar]')).not.toBeNull();
    // The invisible copy inside keeps the width of the button.
    expect(pending.querySelector('[data-testid="ask-placeholder"]')).not.toBeNull();
    await act(async () => about.resolve(ABOUT));
    expect(await screen.findByRole('button', { name: 'Ask soc-ai' })).toBeInTheDocument();
    expect(screen.queryByTestId('ask-pending')).toBeNull();
  });

  it('NEGATIVE CONTROL: with the general chat off, the place is held with no bar', async () => {
    vi.mocked(getAbout).mockResolvedValue({ ...ABOUT, general_chat_enabled: false });
    bar(true);
    await waitFor(() => expect(screen.queryByTestId('ask-pending')).toBeNull());
    expect(screen.getByTestId('ask-placeholder').className).toMatch(/\binvisible\b/);
  });
});
