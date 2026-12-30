import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode, Suspense, lazy, useEffect, useState } from 'react';
import { Link, MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { flushEffects } from '../test/flushEffects';
import {
  RESTORE_WINDOW_MS,
  SECOND_TRY_MS,
  clearNoticeShift,
  pageScrollKey,
  shiftForNotice,
  usePageScroll,
  usePageStartsAtTop,
} from './pageScroll';

// The scroll place of a page on Back (review 2026-12-06, round 4, fA). The
// box is a stand-in for the content pane of the shell. jsdom has no layout,
// so the box clamps its scrollTop to a height that the test sets.

const KEY = pageScrollKey('/list', '');

let height = 0;
const VIEW = 500;
/** A move with no scroll event yet: the browser fires it a frame later. */
let quiet = false;

function makeBox(el: HTMLElement) {
  let top = 0;
  Object.defineProperty(el, 'scrollTop', {
    configurable: true,
    get: () => top,
    set: (v: number) => {
      const next = Math.max(0, Math.min(v, Math.max(0, height - VIEW)));
      if (next === top) return;
      top = next;
      if (!quiet) el.dispatchEvent(new Event('scroll'));
    },
  });
  Object.defineProperty(el, 'scrollHeight', { configurable: true, get: () => height });
  Object.defineProperty(el, 'clientHeight', { configurable: true, get: () => VIEW });
}

/** The list page: its content is ready after the press on "land". The page
 *  is short while it loads, as a loading state is. */
function ListPage({
  grow = 4000,
  replaceOnOpen = null,
  startReady = false,
  hashIsPlace = false,
}: {
  /** The hash of the address names the part of the page on screen. */
  hashIsPlace?: boolean;
  grow?: number;
  /** The address that the page writes while it loads. */
  replaceOnOpen?: string | null;
  /** The content is on screen at the mount, as on the campaign page. */
  startReady?: boolean;
}) {
  const [ready, setReady] = useState(startReady);
  const navigate = useNavigate();
  const ref = usePageScroll(ready, undefined, { hashIsPlace });
  useEffect(() => {
    // The page writes its filters into the address while it loads.
    if (replaceOnOpen) navigate(replaceOnOpen, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <div ref={ref}>
      <button
        type="button"
        onClick={() => {
          height = grow;
          setReady(true);
        }}
      >
        land
      </button>
      <Link to="/item">open</Link>
    </div>
  );
}

function ItemPage() {
  const navigate = useNavigate();
  return (
    <div>
      <button type="button" onClick={() => navigate(-1)}>
        Back
      </button>
      <Link to="/list">List</Link>
      <Link to="/list" state={{ back: true }}>
        Back link
      </Link>
    </div>
  );
}

function mount(entries: string[], list: Parameters<typeof ListPage>[0] = {}, strict = false) {
  const tree = (
    <MemoryRouter initialEntries={entries} initialIndex={entries.length - 1}>
      <div className="overflow-y-auto" data-testid="box">
        <Routes>
          <Route path="/list" element={<ListPage {...list} />} />
          <Route path="/item" element={<ItemPage />} />
        </Routes>
      </div>
    </MemoryRouter>
  );
  render(strict ? <StrictMode>{tree}</StrictMode> : tree);
  const box = screen.getByTestId('box');
  makeBox(box);
  return box;
}

/** Back from the item page to the list: the loading list is short. */
function back(box: HTMLElement) {
  height = 600;
  fireEvent.click(screen.getByRole('button', { name: 'Back' }));
  expect(box.scrollTop).toBe(0);
}

beforeEach(() => {
  sessionStorage.clear();
  height = 0;
  quiet = false;
});
afterEach(() => {
  clearNoticeShift();
  vi.useRealTimers();
  sessionStorage.clear();
});

/** A clock that the test moves, for a check that a try did not happen or
 *  that needs the page to grow before the second try. */
const FAKE = { toFake: ['setTimeout', 'clearTimeout', 'requestAnimationFrame', 'cancelAnimationFrame'] } as const;
function pass(ms: number) {
  flushEffects();
  act(() => {
    vi.advanceTimersByTime(ms);
  });
}

describe('usePageScroll', () => {
  it('puts the place back on Back once the content is ready', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item']);
    back(box);
    // The loading state clamps the box, and the store does not take that 0.
    expect(sessionStorage.getItem(KEY)).toBe('2000');
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
    expect(sessionStorage.getItem(KEY)).toBe('2000');
  });

  it('opens at the top on a fresh open from a link', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/item']);
    // The pane keeps the place of the page before.
    height = 3000;
    box.scrollTop = 1200;
    fireEvent.click(screen.getByRole('link', { name: 'List' }));
    expect(box.scrollTop).toBe(0);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(sessionStorage.getItem(KEY)).toBe('0'));
    expect(box.scrollTop).toBe(0);
    // NEGATIVE CONTROL: the same page and the same place on a Back restore.
    sessionStorage.setItem(KEY, '2000');
    fireEvent.click(screen.getByRole('link', { name: 'open' }));
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
  });

  // triage-x4 (review 2026-12-06): the page link "Investigations" opened
  // the list at the top, and the browser Back then found 0 too.
  it('puts the place back on a page back link, which carries the state back', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/item']);
    height = 600;
    fireEvent.click(screen.getByRole('link', { name: 'Back link' }));
    // The loading state writes no 0 over the place.
    expect(sessionStorage.getItem(KEY)).toBe('2000');
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
    // NEGATIVE CONTROL: the plain link "List" is a fresh open (see above).
  });

  it('tries again when the page is still short at the first try', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item'], { grow: 1500 });
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    // The first try clamps to the page that is on screen.
    pass(SECOND_TRY_MS - 1);
    expect(box.scrollTop).toBe(1000);
    // The clamp is no place of the analyst: the store keeps the old place.
    expect(sessionStorage.getItem(KEY)).toBe('2000');
    // A late panel makes the page long enough before the second try.
    act(() => {
      height = 4000;
    });
    pass(1);
    expect(box.scrollTop).toBe(2000);
  });

  it('tries again under the strict mode of React, which mounts the page twice', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    // The dev server mounts each page twice (main.tsx). The first unmount
    // stopped the restore and wrote the clamp of the short page as the place:
    // the campaign page came back 42 px short.
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item'], { startReady: true }, true);
    height = 1500;
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    pass(SECOND_TRY_MS - 1);
    expect(box.scrollTop).toBe(1000);
    expect(sessionStorage.getItem(KEY)).toBe('2000');
    act(() => {
      height = 4000;
    });
    pass(1);
    expect(box.scrollTop).toBe(2000);
  });

  it('keeps the place when the page leaves before it is long enough', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item'], { grow: 1500 });
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    expect(box.scrollTop).toBe(1000);
    fireEvent.click(screen.getByRole('link', { name: 'open' }));
    expect(sessionStorage.getItem(KEY)).toBe('2000');
    // NEGATIVE CONTROL: the end of the restore window writes the place on
    // screen, because the page can be shorter than it was.
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    pass(RESTORE_WINDOW_MS);
    expect(sessionStorage.getItem(KEY)).toBe('1000');
  });

  it('stops when the analyst scrolls first', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item'], { grow: 1500 });
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    expect(box.scrollTop).toBe(1000);
    // The analyst scrolls up before the late panel lands.
    fireEvent.wheel(box);
    box.scrollTop = 300;
    act(() => {
      height = 4000;
    });
    // The second try would have moved the box by now.
    pass(SECOND_TRY_MS * 2);
    expect(box.scrollTop).toBe(300);
    expect(sessionStorage.getItem(KEY)).toBe('300');
  });

  it('does not restore when the analyst scrolled while the page loaded', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item']);
    back(box);
    fireEvent.keyDown(window, { key: 'PageDown' });
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    pass(SECOND_TRY_MS * 2);
    expect(box.scrollTop).toBe(0);
    // The store takes a new place when the analyst scrolls the content.
    expect(sessionStorage.getItem(KEY)).toBe('2000');
  });

  it('keeps the restore of a Back when the page writes its address while it loads', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list', '/item'], { replaceOnOpen: '/list' });
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
  });

  it('restores when Back comes before the page of the link loads', async () => {
    // The demo walk: the router hid the list while the chunk of the
    // investigation page loaded, and a Back before the load showed the list
    // again. The list had written its window into the address after its first
    // render, and the hook read the place of the first address: 0.
    let loaded: () => void = () => {};
    const Slow = lazy(
      () => new Promise<{ default: typeof ItemPage }>((resolve) => (loaded = () => resolve({ default: ItemPage }))),
    );
    function HistoryBack() {
      const navigate = useNavigate();
      return (
        <button type="button" onClick={() => navigate(-1)}>
          history back
        </button>
      );
    }
    render(
      <MemoryRouter initialEntries={['/list']}>
        <HistoryBack />
        <div className="overflow-y-auto" data-testid="box">
          <Suspense fallback={<p>loading</p>}>
            <Routes>
              <Route path="/list" element={<ListPage replaceOnOpen="/list?range=30d" />} />
              <Route path="/item" element={<Slow />} />
            </Routes>
          </Suspense>
        </div>
      </MemoryRouter>,
    );
    const box = screen.getByTestId('box');
    makeBox(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    fireEvent.wheel(box);
    box.scrollTop = 2000;
    const key = pageScrollKey('/list', '?range=30d');
    expect(sessionStorage.getItem(key)).toBe('2000');
    fireEvent.click(screen.getByRole('link', { name: 'open' }));
    await screen.findByText('loading');
    // The fallback is short, so the pane clamps.
    height = 600;
    box.scrollTop = 0;
    height = 4000;
    fireEvent.click(screen.getByRole('button', { name: 'history back' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
    expect(sessionStorage.getItem(key)).toBe('2000');
    loaded();
  });

  it('stores the place at a press that opens a link before the scroll event comes', () => {
    // A click scrolls its link into view and opens it in one task.
    const box = mount(['/list']);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    quiet = true;
    box.scrollTop = 900;
    // NEGATIVE CONTROL: with no event and no press, the store has no place.
    expect(sessionStorage.getItem(KEY)).toBeNull();
    fireEvent.pointerDown(screen.getByRole('link', { name: 'open' }));
    expect(sessionStorage.getItem(KEY)).toBe('900');
  });

  it('stores the place at a click with no press before it', () => {
    // A screen reader opens a link with a click only.
    const box = mount(['/list']);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    quiet = true;
    box.scrollTop = 900;
    expect(sessionStorage.getItem(KEY)).toBeNull();
    fireEvent.click(screen.getByRole('link', { name: 'open' }));
    expect(sessionStorage.getItem(KEY)).toBe('900');
  });

  // The scroll of a late notice is no move of the analyst (components/LateNotice).
  it('adds the height of a late notice to the place that it puts back', () => {
    vi.useFakeTimers({ toFake: [...FAKE.toFake] });
    sessionStorage.setItem(KEY, '150');
    const box = mount(['/list', '/item']);
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    expect(box.scrollTop).toBe(150);
    shiftForNotice(50);
    box.scrollTop = 200;
    pass(SECOND_TRY_MS);
    expect(box.scrollTop).toBe(200);
    pass(RESTORE_WINDOW_MS);
    expect(box.scrollTop).toBe(200);
    expect(sessionStorage.getItem(KEY)).toBe('150');
  });

  it('stores the place without the height of a late notice', () => {
    const box = mount(['/list'], { startReady: true });
    height = 4000;
    shiftForNotice(50);
    box.scrollTop = 50;
    expect(sessionStorage.getItem(KEY)).toBe('0');
    // NEGATIVE CONTROL: the notice goes, and the place is the scroll again.
    shiftForNotice(-50);
    box.scrollTop = 80;
    expect(sessionStorage.getItem(KEY)).toBe('80');
  });

  it('stores the place that the analyst scrolls to', () => {
    const box = mount(['/list']);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    box.scrollTop = 1750;
    expect(sessionStorage.getItem(KEY)).toBe('1750');
  });
});

// Lab pipeline 4428: Space was still moving the page when the menu opened the
// next one, and the next page stood 369 px down. The box of the shell holds
// each page. This stand-in keeps the steps of a key scroll as Chromium does: a
// write to scrollTop does not end them. A layout as a box with no scroll does.
describe('the start of a page in the box of the shell', () => {
  let left = 0;
  function Start() {
    usePageStartsAtTop('main-content');
    return null;
  }
  /** A page with a long loading state that has no ref, as Campaigns has. */
  function LongLoad() {
    const [ready, setReady] = useState(false);
    const ref = usePageScroll(ready);
    if (!ready) return <button onClick={() => setReady(true)}>land</button>;
    return <div ref={ref}>rows</div>;
  }
  function shell(entries: string[]) {
    height = 4000;
    left = 0;
    render(
      <MemoryRouter initialEntries={entries} initialIndex={entries.length - 1}>
        <main id="main-content" className="overflow-y-auto" data-testid="box">
          <Start />
          <Routes>
            <Route path="/list" element={<ListPage startReady />} />
            <Route path="/slow" element={<LongLoad />} />
            <Route path="/item" element={<ItemPage />} />
          </Routes>
        </main>
        <Link to="/slow">Slow</Link>
        <Link to="/list">Menu</Link>
      </MemoryRouter>,
    );
    const box = screen.getByTestId('box');
    makeBox(box);
    Object.defineProperty(box, 'offsetHeight', {
      configurable: true,
      get: () => {
        if (box.style.overflow === 'visible') left = 0;
        return VIEW;
      },
    });
    return box;
  }
  /** Space moved the page to `at`, and `rest` px of its steps are to come. */
  const pressSpace = (box: HTMLElement, at: number, rest: number) => {
    box.scrollTop = at;
    left = rest;
  };
  const endSteps = (box: HTMLElement) => {
    box.scrollTop += left;
    left = 0;
  };

  it.each([120, 0])('opens at the top while a key scroll at %i px is in progress', (at) => {
    const box = shell(['/item']);
    pressSpace(box, at, 300);
    fireEvent.click(screen.getByRole('link', { name: 'Menu' }));
    endSteps(box);
    expect(box.scrollTop).toBe(0);
    // The box scrolls again.
    expect(box.style.overflow).toBe('');
    // NEGATIVE CONTROL: with no new page the steps go on.
    pressSpace(box, 120, 300);
    endSteps(box);
    expect(box.scrollTop).toBe(420);
  });

  it('opens at the top when the loading state is long and has no ref', () => {
    const box = shell(['/item']);
    box.scrollTop = 1200;
    fireEvent.click(screen.getByRole('link', { name: 'Slow' }));
    expect(box.scrollTop).toBe(0);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    expect(box.scrollTop).toBe(0);
  });

  it('opens at the top on a Back to a page with no stored place', () => {
    const box = shell(['/slow', '/item']);
    box.scrollTop = 1200;
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    expect(box.scrollTop).toBe(0);
  });

  it('leaves the page at the top when the stored place is 1 px', () => {
    // The place of a page under a late notice is a rounded part of a pixel.
    sessionStorage.setItem(KEY, '1');
    const box = shell(['/list', '/item']);
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(box.scrollTop).toBe(0);
  });

  it('puts the place back on Back, and adds no rest of a key scroll', () => {
    sessionStorage.setItem(KEY, '2000');
    const box = shell(['/list', '/item']);
    pressSpace(box, 120, 300);
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    endSteps(box);
    expect(box.scrollTop).toBe(2000);
    expect(sessionStorage.getItem(KEY)).toBe('2000');
  });
});

// Seams Y6: Config names its section in the hash. A hash was an anchor, so
// a Back to /config#section put no place back.
describe('a hash that names the part of the page', () => {
  it('puts the place back on Back when the page says that the hash is a place', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list#models', '/item'], { hashIsPlace: true });
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    await waitFor(() => expect(box.scrollTop).toBe(2000));
  });

  it('NEGATIVE CONTROL: a hash that is an anchor puts no place back', async () => {
    sessionStorage.setItem(KEY, '2000');
    const box = mount(['/list#models', '/item']);
    back(box);
    fireEvent.click(screen.getByRole('button', { name: 'land' }));
    flushEffects();
    await new Promise((r) => setTimeout(r, SECOND_TRY_MS + 50));
    expect(box.scrollTop).toBe(0);
  });
});

// Seams Y6: four pages had no place on Back. Each page that scrolls calls
// the hook and puts its ref on its frame.
const PAGES = import.meta.glob<string>(
  ['../screens/RuleDecision.tsx', '../screens/Operate.tsx', '../screens/Backtest.tsx', '../screens/Config.tsx'],
  { query: '?raw', import: 'default', eager: true },
);
describe('the pages that keep their place on Back', () => {
  it('reads four pages', () => {
    expect(Object.keys(PAGES)).toHaveLength(4);
  });
  it.each(Object.entries(PAGES))('%s calls usePageScroll and puts the ref on its frame', (_path, src) => {
    expect(src).toMatch(/const pageScrollRef = usePageScroll\(/);
    expect(src).toMatch(/ref=\{pageScrollRef\}/);
  });
});

describe('pageScrollKey', () => {
  it('keys a page by its path and its query', () => {
    expect(pageScrollKey('/alerts', '?range=7d')).toBe('soc-ai.scroll:/alerts?range=7d');
    // NEGATIVE CONTROL: another filter is another place.
    expect(pageScrollKey('/alerts', '?range=30d')).not.toBe(pageScrollKey('/alerts', '?range=7d'));
  });

  it('keeps the place of a list under a drawer', () => {
    expect(pageScrollKey('/alerts', '?range=7d&drawer=abc', ['drawer'])).toBe('soc-ai.scroll:/alerts?range=7d');
    expect(pageScrollKey('/alerts', '?drawer=abc', ['drawer'])).toBe('soc-ai.scroll:/alerts');
  });
});
