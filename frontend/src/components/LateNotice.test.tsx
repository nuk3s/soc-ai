// A notice that lands after the rows moves no row (pipeline repair
// 2026-12-27). jsdom has no layout, so the browser test
// tests/browser/test_rows_keep_place.py measures the rows. This file holds the
// decisions: when the page scrolls, and when it stays.
import { act, render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { LateNotice } from './LateNotice';

let resized: () => void = () => {};
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'requestAnimationFrame', 'cancelAnimationFrame'] });
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(cb: () => void) {
        resized = cb;
      }
      observe() {}
      disconnect() {}
    },
  );
  // Each notice is 40 px high, and the rows start under the notices.
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const at = this.id === 'rows' ? 100 + 40 * document.querySelectorAll('.notice').length : 0;
    return { top: at, bottom: this.id === 'head' ? 100 : at } as DOMRect;
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const page = (rows: boolean, notices: number) => (
  <MemoryRouter>
    <main id="main-content">
      <div id="head" />
      <LateNotice rowsShown={rows}>
        {Array.from({ length: notices }, (_, i) => (
          <p key={i} className="notice" />
        ))}
      </LateNotice>
      <div id="rows" />
    </main>
  </MemoryRouter>
);
const top = () => document.getElementById('main-content')!.scrollTop;
const paint = () => act(() => vi.runAllTimers());

it('scrolls the page by each notice that lands after the rows, and back when it goes', () => {
  const { rerender } = render(page(true, 0));
  paint();
  rerender(page(true, 1));
  resized();
  expect(top()).toBe(40);
  rerender(page(true, 2));
  resized();
  expect(top()).toBe(80);
  rerender(page(true, 0));
  resized();
  expect(top()).toBe(0);
});

it('stays at the top when the notice lands before the rows, or in one frame with them', () => {
  const { rerender } = render(page(false, 0));
  paint();
  rerender(page(false, 1));
  resized();
  expect(top()).toBe(0);
  rerender(page(true, 2));
  resized();
  expect(top()).toBe(0);
});

it('stays when a notice grows at a press', () => {
  render(page(true, 1));
  paint();
  resized();
  expect(top()).toBe(0);
});
