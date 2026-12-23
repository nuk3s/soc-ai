// Pins the shared modal-focus contract (DESIGN Q10): ShellContext exposes a
// modal stack so ANY open surface (drawer OR palette) reads as `modalOpen`,
// which the Alerts triage key layer keys off to disarm destructive shortcuts.
import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { ShellProvider, useShell } from './ShellContext';

const wrapper = ({ children }: { children: ReactNode }) => <ShellProvider>{children}</ShellProvider>;

describe('ShellContext modal stack', () => {
  it('modalOpen tracks push/pop and never resurrects from a negative count', () => {
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.modalOpen).toBe(false);

    act(() => result.current.pushModal());
    expect(result.current.modalOpen).toBe(true);

    // two open, one closed → still a modal open (nested surfaces)
    act(() => result.current.pushModal());
    act(() => result.current.popModal());
    expect(result.current.modalOpen).toBe(true);

    act(() => result.current.popModal());
    expect(result.current.modalOpen).toBe(false);

    // popping past zero is clamped — no negative count flipping back to "open"
    act(() => result.current.popModal());
    act(() => result.current.pushModal());
    expect(result.current.modalOpen).toBe(true);
  });

  it('an open palette reads as a modal even with an empty modal count', () => {
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.modalOpen).toBe(false);

    act(() => result.current.openPalette());
    expect(result.current.paletteOpen).toBe(true);
    expect(result.current.modalOpen).toBe(true);

    act(() => result.current.closePalette());
    expect(result.current.modalOpen).toBe(false);
  });
});

// Dogfood 2026-12-15 and review M1: at 390 px the sidebar stayed open at
// 212 px, so the page had 178 px. The rail of 64 px still left 326 px, and a
// stored Expand or a window narrowed to 390 px brought the 212 px back. Below
// 640 px the sidebar is now a drawer over the page. Between 640 and 900 px it
// starts as the rail.
describe('the sidebar on a narrow screen', () => {
  const NAV_KEY = 'soc-ai:navCollapsed';
  const realMatchMedia = window.matchMedia;
  let width = 1280;
  const lists: { query: string; fire: () => void }[] = [];

  function maxOf(query: string): number {
    const m = /max-width:\s*(\d+)px/.exec(query);
    return m ? Number(m[1]) : Infinity;
  }

  function screenOf(w: number) {
    width = w;
    window.matchMedia = ((query: string) => {
      const listeners = new Set<() => void>();
      const list = {
        get matches() {
          return width <= maxOf(query);
        },
        media: query,
        onchange: null,
        addEventListener: (_: string, fn: () => void) => listeners.add(fn),
        removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
        addListener: () => undefined,
        removeListener: () => undefined,
        dispatchEvent: () => false,
      };
      lists.push({ query, fire: () => listeners.forEach((fn) => fn()) });
      return list;
    }) as unknown as typeof window.matchMedia;
  }

  function resize(w: number) {
    width = w;
    act(() => lists.forEach((l) => l.fire()));
  }

  afterEach(() => {
    window.matchMedia = realMatchMedia;
    localStorage.removeItem(NAV_KEY);
    lists.length = 0;
  });

  it('is a closed drawer under 640 px, and the stored choice does not apply', () => {
    screenOf(390);
    localStorage.setItem(NAV_KEY, '0');
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.drawer).toBe(true);
    expect(result.current.drawerOpen).toBe(false);
    // The drawer holds the whole sidebar, never the rail.
    expect(result.current.collapsed).toBe(false);
  });

  it('opens and closes the drawer with the toggle, and writes no choice', () => {
    screenOf(500);
    const { result } = renderHook(() => useShell(), { wrapper });
    act(() => result.current.toggleNav());
    expect(result.current.drawerOpen).toBe(true);
    act(() => result.current.closeDrawer());
    expect(result.current.drawerOpen).toBe(false);
    act(() => result.current.openDrawer());
    expect(result.current.drawerOpen).toBe(true);
    expect(localStorage.getItem(NAV_KEY)).toBeNull();
  });

  it('starts as the rail between 640 and 900 px with no choice of the operator', () => {
    screenOf(768);
    localStorage.removeItem(NAV_KEY);
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.drawer).toBe(false);
    expect(result.current.collapsed).toBe(true);
    // The default is no choice: nothing goes to the store.
    expect(localStorage.getItem(NAV_KEY)).toBeNull();
  });

  it('keeps the choice of the operator at 640 px and more', () => {
    screenOf(768);
    localStorage.setItem(NAV_KEY, '0');
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.collapsed).toBe(false);
    act(() => result.current.toggleNav());
    expect(result.current.collapsed).toBe(true);
    expect(localStorage.getItem(NAV_KEY)).toBe('1');
  });

  it('switches the mode when the window changes width', () => {
    screenOf(1280);
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.drawer).toBe(false);
    expect(result.current.collapsed).toBe(false);
    resize(800);
    expect(result.current.collapsed).toBe(true);
    resize(390);
    expect(result.current.drawer).toBe(true);
    act(() => result.current.openDrawer());
    expect(result.current.drawerOpen).toBe(true);
    // A wide window forgets the open drawer.
    resize(1280);
    expect(result.current.drawer).toBe(false);
    expect(result.current.drawerOpen).toBe(false);
    expect(result.current.collapsed).toBe(false);
    resize(390);
    expect(result.current.drawerOpen).toBe(false);
  });

  it('starts open on a wide screen', () => {
    // NEGATIVE CONTROL: a wide screen keeps the sidebar open.
    screenOf(1100);
    const { result } = renderHook(() => useShell(), { wrapper });
    expect(result.current.collapsed).toBe(false);
    expect(result.current.drawer).toBe(false);
  });
});
