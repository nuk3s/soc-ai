// The one chat (owner, 2026-10-07: "We need to uniform how the AI chat feature
// works. Sometimes it is a collapsible bubble, sometimes it is a panel.").
//
// What these pin about the Ask soc-ai panel, scope by scope:
//   * one button opens it; its label is one on every page, and its name and
//     the scope line of the panel name the object the page shows;
//   * each scope keeps its own thread, and its draft survives a close;
//   * the general scope is one thread on every page;
//   * focus moves into the input on open and back to the opener on close,
//     and Escape closes the panel, never a drawer under it;
//   * the shortcut opens it, but not while the analyst types.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useState } from 'react';
import { Link, MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
  clearGeneralChat: vi.fn(),
  getHostChat: vi.fn(),
  postHostChat: vi.fn(),
  getChatThread: vi.fn(),
  postChat: vi.fn(),
}));

import { getGeneralChat, getHostChat, postGeneralChat, postHostChat } from '../lib/api';
import { ScopedPage, WithChat } from '../test/chatHarness';
import { AskSocAiButton } from './AskPanel';
import { Drawer } from './Drawer';

// TEST-NET-1 (RFC 5737). The leak gate reads tests too.
const HOST_A = '192.0.2.10';
const HOST_B = '192.0.2.11';

const thread = (messages: ChatThread['messages'], over: Partial<ChatThread> = {}): ChatThread => ({
  messages,
  pending: false,
  ...over,
});
const said = (text: string): ChatThread['messages'][number] => ({ role: 'assistant', text });

/** Two plain pages, two host pages, and links between them. */
function App({
  generalEnabled = true,
  at = '/alerts',
  children,
}: {
  generalEnabled?: boolean;
  at?: string;
  children?: React.ReactNode;
}) {
  return (
    <MemoryRouter initialEntries={[at]}>
      <WithChat generalEnabled={generalEnabled}>
        {children}
        <nav>
          <Link to="/alerts">Alerts page</Link>
          <Link to="/hunts">Hunts page</Link>
          <Link to={`/hosts/${HOST_A}`}>Host A page</Link>
          <Link to={`/hosts/${HOST_B}`}>Host B page</Link>
        </nav>
        <input aria-label="Filter" />
        <Routes>
          <Route path="/alerts" element={<div data-testid="page-alerts" />} />
          <Route path="/hunts" element={<div data-testid="page-hunts" />} />
          <Route
            path={`/hosts/${HOST_A}`}
            element={<ScopedPage key="a" scope={{ kind: 'host', id: HOST_A, name: 'web-01' }} />}
          />
          <Route
            path={`/hosts/${HOST_B}`}
            element={<ScopedPage key="b" scope={{ kind: 'host', id: HOST_B, name: 'db-01' }} />}
          />
        </Routes>
      </WithChat>
    </MemoryRouter>
  );
}

const panel = () => screen.queryByRole('dialog', { name: 'Ask soc-ai' });
const input = () => screen.getByPlaceholderText(/^Ask /) as HTMLTextAreaElement;
const go = (name: string) => fireEvent.click(screen.getByRole('link', { name }));

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  vi.mocked(getGeneralChat).mockResolvedValue(thread([]));
  vi.mocked(postGeneralChat).mockResolvedValue(thread([], { pending: true }));
  vi.mocked(getHostChat).mockImplementation(async (ip) =>
    thread([said(ip === HOST_A ? 'Host A is a web server.' : 'Host B is a database.')]),
  );
  vi.mocked(postHostChat).mockResolvedValue(thread([], { pending: true }));
});

describe('the button', () => {
  it('names the object of the page, and reads plain on a page with none', () => {
    render(<App />);
    expect(screen.getByRole('button', { name: 'Ask soc-ai' })).toBeTruthy();
    go('Host A page');
    expect(screen.getByRole('button', { name: 'Ask soc-ai about this host' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Ask soc-ai' })).toBeNull();
  });

  // Review 2026-12-05, system-14: the button reads "Ask soc-ai" on every page
  // and keeps one width, so the top bar does not move. The accessible name
  // and the title keep the object, and the panel names it in its scope line.
  it('shows one label on every page and keeps the object in its name', () => {
    render(<App />);
    expect(screen.getByRole('button', { name: 'Ask soc-ai' }).textContent).toBe('Ask soc-ai');
    go('Host A page');
    const button = screen.getByRole('button', { name: 'Ask soc-ai about this host' });
    expect(button.textContent).toBe('Ask soc-ai');
    expect(button.getAttribute('title')).toMatch(/^Ask soc-ai about this host\. The shortcut is /);
    fireEvent.click(button);
    expect(screen.getByTestId('ask-scope-title').textContent).toBe('This host');
    const name = screen.getByTestId('ask-scope-name');
    expect(name.textContent).toBe('web-01');
    // The name is a line of sans text, not a mono token in the title row.
    expect(name.className).not.toMatch(/font-mono/);
    expect(name.parentElement?.getAttribute('data-testid')).toBe('ask-scope');
  });

  // Seams 2026-12-06, S4: the copy in the alert drawer toolbar was the
  // loudest control there, and the toolbar wrapped. The drawer copy is quiet
  // and small. The top bar copy keeps the secondary look.
  it('has a quiet copy for a drawer toolbar, and the top bar keeps its look', () => {
    render(
      <App>
        <div data-testid="drawer-toolbar">
          <AskSocAiButton quiet />
        </div>
      </App>,
    );
    const [top, drawer] = screen.getAllByRole('button', { name: 'Ask soc-ai' });
    expect(top).toHaveAttribute('data-variant', 'secondary');
    expect(top.querySelector('svg')?.getAttribute('class')).toContain('text-accent');
    expect(drawer.closest('[data-testid="drawer-toolbar"]')).not.toBeNull();
    expect(drawer).toHaveAttribute('data-variant', 'quiet');
    expect(drawer.querySelector('svg')?.getAttribute('class') ?? '').not.toContain('text-accent');
  });

  it('holds its place while the chat is not available, so the bar does not move', () => {
    render(<App generalEnabled={false} />);
    const holder = screen.getByTestId('ask-placeholder');
    expect(holder.className).toMatch(/\binvisible\b/);
    expect(holder.getAttribute('aria-hidden')).toBe('true');
    expect((holder as HTMLButtonElement).disabled).toBe(true);
    go('Host A page');
    expect(screen.queryByTestId('ask-placeholder')).toBeNull();
  });

  // Walk 3 (2026-12-06, shell-x2): below the dock width the panel lies over
  // the page and draws no dim. The page stays live and bright, because the
  // chat is about that page. The drawer shadow keeps the panel as a layer, and
  // it hides where the panel docks (1652 px with the sidebar open).
  it('draws no dim over the page and keeps the shadow below the dock width', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    expect(screen.queryByTestId('ask-dim')).toBeNull();
    const panel = document.querySelector('[data-ask-panel]')!;
    expect(panel.className).toMatch(/shadow-drawer/);
    expect(panel.className).toMatch(/min-\[1652px\]:shadow-none/);
    expect(panel.className).not.toMatch(/min-\[1440px\]/);
  });

  // Walk 4 (2026-12-07, shell-y1): over the page the panel covered the
  // search, the clock, the health chip and the bell. Below the dock width it
  // starts under the top bar. Where it docks it takes the whole height.
  it('starts under the top bar below the dock width', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    const classes = document.querySelector('[data-ask-panel]')!.className.split(/\s+/);
    expect(classes).toContain('top-[52px]');
    expect(classes).toContain('min-[1652px]:top-0');
    expect(classes).not.toContain('top-0');
  });

  it('hides the shadow from 1440 px when the sidebar is collapsed', () => {
    localStorage.setItem('soc-ai:navCollapsed', '1');
    try {
      render(<App />);
      fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
      expect(document.querySelector('[data-ask-panel]')!.className).toMatch(/min-\[1440px\]:shadow-none/);
    } finally {
      localStorage.removeItem('soc-ai:navCollapsed');
    }
  });

  it('is absent on a page with no object when the general chat is off', () => {
    render(<App generalEnabled={false} />);
    expect(screen.queryByRole('button', { name: /^Ask soc-ai/ })).toBeNull();
    // Control: an object scope has no switch, so the host page still offers it.
    go('Host A page');
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(panel()).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Switch to general' })).toBeNull();
  });
});

describe('focus and Escape', () => {
  it('moves the focus into the input on open, and Escape returns it to the button', async () => {
    render(<App />);
    const button = screen.getByRole('button', { name: 'Ask soc-ai' });
    button.focus();
    fireEvent.click(button);
    expect(panel()).toBeTruthy();
    expect(document.activeElement).toBe(input());

    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(panel()).toBeNull();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Ask soc-ai' }));
  });

  it('the close control returns the focus too', () => {
    render(<App />);
    const button = screen.getByRole('button', { name: 'Ask soc-ai' });
    button.focus();
    fireEvent.click(button);
    fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
    expect(panel()).toBeNull();
    expect(document.activeElement).toBe(button);
  });

  it('Escape closes the panel and leaves a drawer under it open', () => {
    function DrawerPage() {
      const [open, setOpen] = useState(true);
      return (
        <Drawer open={open} onClose={() => setOpen(false)} ariaLabel="Alert report">
          <ScopedPage scope={{ kind: 'host', id: HOST_A, name: 'web-01' }} />
          <span>drawer body</span>
        </Drawer>
      );
    }
    render(
      <MemoryRouter>
        <WithChat>
          <DrawerPage />
        </WithChat>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(panel()).toBeTruthy();
    fireEvent.keyDown(input(), { key: 'Escape' });
    expect(panel()).toBeNull();
    // Negative control: the drawer did not take the same key.
    expect(screen.getByRole('dialog', { name: 'Alert report' })).toBeTruthy();
    // A second Escape, with the panel gone, is the drawer's.
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Alert report' })).toBeNull();
  });
});

describe('the shortcut', () => {
  it('opens the panel on the page scope', () => {
    render(<App at={`/hosts/${HOST_A}`} />);
    fireEvent.keyDown(document.body, { key: 'c' });
    expect(panel()).toBeTruthy();
    expect(screen.getByTestId('ask-scope-title').textContent).toBe('This host');
  });

  it('does not fire while the analyst types in a field', () => {
    render(<App />);
    const filter = screen.getByRole('textbox', { name: 'Filter' });
    filter.focus();
    fireEvent.keyDown(filter, { key: 'c' });
    expect(panel()).toBeNull();
  });

  // Walk 2026-12-22, card-1: the key opened the panel behind the glossary and
  // behind the first-visit card, and the focus went under the dim.
  it('does nothing behind a dialog with no Ask button', () => {
    render(
      <App>
        <Drawer open onClose={() => {}} ariaLabel="Glossary">
          <p>One sentence for each term.</p>
        </Drawer>
      </App>,
    );
    fireEvent.keyDown(document.body, { key: 'c' });
    expect(panel()).toBeNull();
  });

  // NEGATIVE CONTROL: the drawer of an alert offers the panel.
  it('opens the panel from a drawer that holds an Ask button', () => {
    render(
      <App>
        <Drawer open onClose={() => {}} ariaLabel="Alert report">
          <AskSocAiButton />
        </Drawer>
      </App>,
    );
    fireEvent.keyDown(document.body, { key: 'c' });
    expect(panel()).toBeTruthy();
  });
});

describe('a thread per scope', () => {
  it('keeps each host thread apart, and reads it again on reopen', async () => {
    render(<App at={`/hosts/${HOST_A}`} />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(await screen.findByText('Host A is a web server.')).toBeTruthy();

    // The panel follows the page to the next host and shows that host's thread.
    go('Host B page');
    expect(await screen.findByText('Host B is a database.')).toBeTruthy();
    expect(screen.queryByText('Host A is a web server.')).toBeNull();
    expect(screen.getByTestId('ask-scope-name').textContent).toBe('db-01');

    // Close and reopen: the same thread comes back from the server.
    fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
    expect(panel()).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(await screen.findByText('Host B is a database.')).toBeTruthy();
    expect(vi.mocked(getHostChat).mock.calls.map((c) => c[0])).toEqual([HOST_A, HOST_B, HOST_B]);
  });

  it('keeps the draft of each scope when the panel closes', () => {
    render(<App at={`/hosts/${HOST_A}`} />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    fireEvent.change(input(), { target: { value: 'who is on port 22?' } });
    fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(input().value).toBe('who is on port 22?');

    // Another scope has its own draft. Negative control: it starts empty.
    fireEvent.click(screen.getByRole('button', { name: 'Switch to general' }));
    expect(input().value).toBe('');
    fireEvent.click(screen.getByRole('button', { name: 'Back to this host' }));
    expect(input().value).toBe('who is on port 22?');
  });

  it('states the scope at the top and switches to the general thread and back', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([said('You have 3 datasets.')]));
    render(<App at={`/hosts/${HOST_A}`} />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    expect(screen.getByTestId('ask-scope-title').textContent).toBe('This host');

    fireEvent.click(screen.getByRole('button', { name: 'Switch to general' }));
    expect(screen.getByTestId('ask-scope-title').textContent).toBe('General');
    expect(await screen.findByText('You have 3 datasets.')).toBeTruthy();
    expect(screen.queryByText('Host A is a web server.')).toBeNull();
    // The switch moves the focus into the new thread's input.
    expect(document.activeElement).toBe(input());

    fireEvent.click(screen.getByRole('button', { name: 'Back to this host' }));
    expect(await screen.findByText('Host A is a web server.')).toBeTruthy();
  });
});

describe('the general scope is one thread', () => {
  it('shows the same thread on every page with no object, and on a host page after the switch', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([]));
    vi.mocked(postGeneralChat).mockResolvedValue(
      thread([{ role: 'user', text: 'noisiest rule?' }, said('ET SCAN, 412 events.')]),
    );
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    fireEvent.change(input(), { target: { value: 'noisiest rule?' } });
    await act(async () => {
      fireEvent.click(screen.getByLabelText('Send'));
    });
    expect(await screen.findByText('ET SCAN, 412 events.')).toBeTruthy();

    // The server now holds the turn. Every read of the general thread returns it.
    vi.mocked(getGeneralChat).mockResolvedValue(
      thread([{ role: 'user', text: 'noisiest rule?' }, said('ET SCAN, 412 events.')]),
    );
    go('Hunts page');
    expect(panel()).toBeTruthy();
    expect(screen.getByText('ET SCAN, 412 events.')).toBeTruthy();

    go('Host A page');
    expect(await screen.findByText('Host A is a web server.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Switch to general' }));
    expect(await screen.findByText('ET SCAN, 412 events.')).toBeTruthy();
    // One general thread: every read and write took no id.
    for (const call of vi.mocked(getGeneralChat).mock.calls) expect(call).toEqual([]);
    expect(postGeneralChat).toHaveBeenCalledTimes(1);
  });
});

describe('the chips', () => {
  it('send the question on click in every scope', async () => {
    vi.mocked(getHostChat).mockResolvedValue(thread([]));
    render(<App at={`/hosts/${HOST_A}`} />);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai about this host' }));
    // The questions show after the read of the thread.
    const starter = await screen.findByRole('button', { name: 'Who has it talked to today?' });
    await act(async () => {
      fireEvent.click(starter);
    });
    await waitFor(() =>
      expect(postHostChat).toHaveBeenCalledWith(HOST_A, 'Who has it talked to today?'),
    );
  });
});
