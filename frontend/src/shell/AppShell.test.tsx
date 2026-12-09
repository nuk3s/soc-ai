// The demo honesty banner is the public demo's core invariant: EVERY screen
// must state plainly that what's shown is a recorded real run. It renders in
// the shell (so all routes get it), driven by one open GET /api/v1/demo-status,
// and must be absent — with zero other UI difference and zero console noise —
// on real deployments or when the backend can't be reached.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppShell } from './AppShell';
import { ShellProvider } from './ShellContext';

// Pinned literally (not imported) so a copy edit can't silently self-approve.
const BANNER_COPY =
  'Demo. Some investigations are recordings from a test grid. A script generated the rest. Nothing here is live.';

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

/**
 * Route the demo-status probe; every OTHER shell fetch (me, workspaces,
 * notifications) rejects like an unreachable backend — all of those callers
 * are fail-soft, so the shell still renders with placeholders.
 */
function mockFetch(demoStatus: 'true' | 'false' | 'down') {
  fetchMock.mockImplementation((input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith('/demo-status')) {
      if (demoStatus === 'down') return Promise.reject(new TypeError('backend down'));
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ demo: demoStatus === 'true' }),
      } as Response);
    }
    return Promise.reject(new TypeError('offline'));
  });
}

function renderShell() {
  return render(
    <MemoryRouter>
      <ShellProvider>
        <AppShell />
      </ShellProvider>
    </MemoryRouter>,
  );
}

describe('AppShell demo banner', () => {
  it('pins the honesty banner when the backend reports demo mode', async () => {
    mockFetch('true');
    renderShell();
    // The route fallback is a status too while the shell waits on /me, so pick
    // the banner by its copy.
    const banner = await waitFor(() => {
      const el = screen.getAllByRole('status').find((s) => s.textContent?.includes(BANNER_COPY));
      expect(el).toBeTruthy();
      return el!;
    });
    expect(banner).toHaveTextContent(BANNER_COPY);
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/demo-status', expect.anything());
  });

  it('renders no banner on a real (non-demo) deployment', async () => {
    mockFetch('false');
    renderShell();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith('/api/v1/demo-status', expect.anything()),
    );
    expect(screen.queryByText(BANNER_COPY)).toBeNull();
  });

  it('fails soft when the backend is unreachable — no banner, no crash', async () => {
    mockFetch('down');
    renderShell();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith('/api/v1/demo-status', expect.anything()),
    );
    expect(screen.queryByText(BANNER_COPY)).toBeNull();
  });
});

// Review 2026-12-05, system-17 and triage-18: at 1440 px and more the open Ask
// soc-ai panel docks, and the column of the top bar and the page ends at its
// left edge. Below 1440 px the column keeps its width, and the panel lies over
// the page with a dim (AskPanel.test).
describe('AppShell column beside the Ask panel', () => {
  it('takes the right margin of the panel only while the panel is open', async () => {
    const { fireEvent } = await import('@testing-library/react');
    const { ShellColumn } = await import('./AppShell');
    const { WithChat } = await import('../test/chatHarness');
    render(
      <MemoryRouter>
        <WithChat>
          <ShellColumn>
            <div data-testid="page" />
          </ShellColumn>
        </WithChat>
      </MemoryRouter>,
    );
    const column = screen.getByTestId('shell-column');
    expect(column.classList.contains('shell-column')).toBe(true);
    expect(column.hasAttribute('data-ask-docked')).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'Ask soc-ai' }));
    expect(column.hasAttribute('data-ask-docked')).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
    expect(column.hasAttribute('data-ask-docked')).toBe(false);
  });

  // Review shell-r1: at 1440 px with the sidebar open the docked column was
  // 788 px, and Alerts broke up. The dock now keeps a column of about 1000 px:
  // 1652 px with the sidebar open, 1440 px with it collapsed.
  it('holds the margin rules in index.css at the widths that keep the page column', async () => {
    const { readFileSync } = await import('node:fs');
    const { resolve } = await import('node:path');
    const { ASK_DOCK_MIN_COLLAPSED_PX, ASK_DOCK_MIN_PX } = await import('../components/AskPanel');
    const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8');
    const open = css.match(/@media \(min-width: (\d+)px\) \{\s*\.shell-column\[data-ask-docked\] \{\s*margin-right: (\d+)px;/);
    const collapsed = css.match(
      /@media \(min-width: (\d+)px\) \{\s*\.shell-column\[data-ask-docked\]\[data-nav-collapsed\] \{\s*margin-right: (\d+)px;/,
    );
    expect(open?.slice(1)).toEqual([String(ASK_DOCK_MIN_PX), '440']);
    expect(collapsed?.slice(1)).toEqual([String(ASK_DOCK_MIN_COLLAPSED_PX), '440']);
    // The page column at the dock width: viewport minus sidebar minus panel.
    expect(ASK_DOCK_MIN_PX - 212 - 440).toBeGreaterThanOrEqual(1000);
    expect(ASK_DOCK_MIN_COLLAPSED_PX - 64 - 440).toBeGreaterThanOrEqual(930);
  });

  it('marks the column when the sidebar is collapsed', async () => {
    const { fireEvent } = await import('@testing-library/react');
    const { ShellColumn } = await import('./AppShell');
    const { WithChat } = await import('../test/chatHarness');
    const { useShell } = await import('./ShellContext');
    function Toggle() {
      const { toggleNav } = useShell();
      return <button onClick={toggleNav}>toggle the sidebar</button>;
    }
    localStorage.removeItem('soc-ai:navCollapsed');
    render(
      <MemoryRouter>
        <WithChat>
          <Toggle />
          <ShellColumn>
            <div data-testid="page" />
          </ShellColumn>
        </WithChat>
      </MemoryRouter>,
    );
    const column = screen.getByTestId('shell-column');
    expect(column.hasAttribute('data-nav-collapsed')).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: 'toggle the sidebar' }));
    expect(column.hasAttribute('data-nav-collapsed')).toBe(true);
    localStorage.removeItem('soc-ai:navCollapsed');
  });
});

// Review 2026-12-06, shell-w9. The shell had no skip link, and 22 Tab presses
// came before the first control of a page.
describe('AppShell skip link', () => {
  it('is the first focusable element and moves the focus to the page', async () => {
    mockFetch('false');
    const { container } = renderShell();
    const skip = await screen.findByTestId('skip-to-page');
    const focusable = container.querySelectorAll('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])');
    expect(focusable[0]).toBe(skip);
    expect(skip.textContent).toBe('Skip to the page');
    const main = screen.getByRole('main');
    expect(document.activeElement).not.toBe(main);
    fireEvent.click(skip);
    expect(document.activeElement).toBe(main);
    // The address keeps its hash: the Settings page reads it.
    expect(window.location.hash).toBe('');
  });
});
