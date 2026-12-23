// Below 640 px the sidebar is a drawer over the page (review M1, review G3
// finding 13). At 390 px the rail of 64 px left the page 326 px, and a stored
// Expand brought back the sidebar of 212 px, which left 178 px. The drawer is
// closed at the start. The menu button of the top bar opens it. A route
// change, Escape and a press outside close it. It keeps the focus inside and
// counts in the modal stack of the shell, so the page keys do not act under it.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(() => Promise.resolve({ username: 'analyst', role: 'analyst', status: '' })),
  getAbout: vi.fn(() => Promise.reject(new Error('off'))),
  getWorkspaces: vi.fn(() => Promise.resolve([])),
  getNotifications: vi.fn(() => Promise.resolve([])),
  getHealth: vi.fn(() =>
    Promise.resolve({
      es: { ok: true, detail: 'ok' },
      llm: { ok: true, detail: 'ok' },
      so: { ok: true, detail: 'ok' },
      pcap: null,
    }),
  ),
}));

import { ShellProvider, useShell } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

const NAV_KEY = 'soc-ai:navCollapsed';
const realMatchMedia = window.matchMedia;

function screenOf(width: number) {
  window.matchMedia = ((query: string) => {
    const m = /max-width:\s*(\d+)px/.exec(query);
    return {
      matches: m ? width <= Number(m[1]) : false,
      media: query,
      onchange: null,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      addListener: () => undefined,
      removeListener: () => undefined,
      dispatchEvent: () => false,
    };
  }) as unknown as typeof window.matchMedia;
}

let modalOpen = false;
function Probe() {
  modalOpen = useShell().modalOpen;
  const navigate = useNavigate();
  return (
    <button type="button" onClick={() => navigate('/alerts')}>
      page link
    </button>
  );
}

const flush = () =>
  act(async () => {
    await Promise.resolve();
  });

async function mount() {
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ShellProvider>
        <Sidebar />
        <Topbar />
        <Probe />
      </ShellProvider>
    </MemoryRouter>,
  );
  await flush();
}

async function openDrawer() {
  fireEvent.click(screen.getByTestId('topbar-menu'));
  // The surface moves the focus in on the next tick.
  await act(async () => {
    await new Promise((r) => setTimeout(r, 5));
  });
}

beforeEach(() => {
  localStorage.removeItem(NAV_KEY);
  modalOpen = false;
});

afterEach(() => {
  window.matchMedia = realMatchMedia;
  localStorage.removeItem(NAV_KEY);
});

describe('the drawer of the sidebar under 640 px', () => {
  it('starts closed and takes no room, even with a stored Expand', async () => {
    screenOf(390);
    localStorage.setItem(NAV_KEY, '0');
    await mount();
    expect(screen.queryByTestId('sidebar')).toBeNull();
    const menu = screen.getByTestId('topbar-menu');
    expect(menu).toHaveAccessibleName('Open the menu');
    expect(menu.getAttribute('aria-expanded')).toBe('false');
  });

  it('opens from the menu button as a modal dialog that holds the focus', async () => {
    screenOf(390);
    await mount();
    await openDrawer();
    const drawer = screen.getByRole('dialog', { name: 'Menu' });
    expect(drawer.getAttribute('data-mode')).toBe('drawer');
    expect(drawer.getAttribute('aria-modal')).toBe('true');
    expect(drawer.style.width).toBe('212px');
    expect(screen.getByTestId('topbar-menu').getAttribute('aria-expanded')).toBe('true');
    // The labels show: the drawer holds the whole sidebar.
    expect(screen.getByText('Alerts')).toBeTruthy();
    expect(drawer.contains(document.activeElement)).toBe(true);
    // The page keys read the modal stack.
    expect(modalOpen).toBe(true);
  });

  it('closes on Escape and gives the focus back to the menu button', async () => {
    screenOf(390);
    await mount();
    await openDrawer();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('sidebar')).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId('topbar-menu'));
    expect(modalOpen).toBe(false);
  });

  it('closes on a press outside the drawer', async () => {
    screenOf(390);
    await mount();
    await openDrawer();
    fireEvent.click(screen.getByTestId('sidebar-drawer-dim'));
    expect(screen.queryByTestId('sidebar')).toBeNull();
  });

  it('closes on a route change', async () => {
    screenOf(390);
    await mount();
    await openDrawer();
    fireEvent.click(screen.getByRole('link', { name: /^Alerts/ }));
    await flush();
    expect(screen.queryByTestId('sidebar')).toBeNull();
    await openDrawer();
    fireEvent.click(screen.getByText('page link'));
    await flush();
    expect(screen.queryByTestId('sidebar')).toBeNull();
  });

  it('keeps Tab inside the open drawer', async () => {
    screenOf(390);
    await mount();
    await openDrawer();
    const drawer = screen.getByTestId('sidebar');
    const close = screen.getByRole('button', { name: 'Close the menu' });
    close.focus();
    // Tab from the last stops cycles to the first stop of the drawer.
    const stops = drawer.querySelectorAll<HTMLElement>('a[href],button:not([disabled])');
    stops[stops.length - 1].focus();
    fireEvent.keyDown(window, { key: 'Tab' });
    expect(drawer.contains(document.activeElement)).toBe(true);
    fireEvent.click(close);
    expect(screen.queryByTestId('sidebar')).toBeNull();
  });

  it('NEGATIVE CONTROL: at 768 px the sidebar is the rail in the row, with no menu button', async () => {
    screenOf(768);
    await mount();
    const sidebar = screen.getByTestId('sidebar');
    expect(sidebar.getAttribute('data-mode')).toBe('rail');
    expect(sidebar.getAttribute('role')).toBeNull();
    expect(sidebar.style.width).toBe('64px');
    expect(screen.queryByTestId('topbar-menu')).toBeNull();
  });

  it('NEGATIVE CONTROL: at 1100 px the sidebar is wide', async () => {
    screenOf(1100);
    await mount();
    expect(screen.getByTestId('sidebar').getAttribute('data-mode')).toBe('wide');
    expect(screen.queryByTestId('topbar-menu')).toBeNull();
  });
});
