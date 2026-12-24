// The mark of a read that no action of the visitor started. The server then
// lets the idle time of the private copy go on, so a tab that a visitor forgot
// does not keep a place of the demo.
import { readFileSync } from 'node:fs';
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ackEvents, getCampaigns } from './api';
import { DemoBanner } from './demo';
import { NO_COPY, rememberCopy, setDemoCopy, type DemoCopy } from './demoCopy';
import { useAsync } from './useAsync';

const MARK = 'X-Demo-No-Action';
const ACTIVE: DemoCopy = { mode: 'open', copy: 'active', endsAt: new Date(Date.now() + 2 * 3600_000).toISOString() };

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  setDemoCopy(NO_COPY);
  rememberCopy(false);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

/** A page with the banner, and one list that reads again each 15 s. */
async function openPage(copy: DemoCopy) {
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) =>
      Promise.resolve(
        new Response(
          JSON.stringify(url.endsWith('/demo-status') ? { demo: true, interactive: true, copy: 'active', endsAt: ACTIVE.endsAt } : []),
        ),
      ),
    ),
  );
  setDemoCopy(copy);
  // The banner loads its part of the console with a dynamic import. The fake
  // clock starts after it, and the page then opens again on that clock.
  const first = render(<DemoBanner />, { wrapper: MemoryRouter });
  if (copy.mode === 'open') await screen.findByRole('button', { name: 'About this demo' });
  first.unmount();
  vi.useFakeTimers();
  function List() {
    const list = useAsync(getCampaigns, [], { refetchInterval: 15_000 });
    return <button onClick={list.refetch}>Read again</button>;
  }
  await act(async () => {
    render(
      <MemoryRouter>
        <DemoBanner />
        <List />
      </MemoryRouter>,
    );
  });
}

/** For each read of the list since the last question: whether it had the mark. */
function marks(): boolean[] {
  const calls = vi.mocked(fetch).mock.calls.filter(([url]) => String(url).includes('/campaigns'));
  const out = calls.map(([, init]) => MARK in ((init?.headers ?? {}) as Record<string, string>));
  vi.mocked(fetch).mockClear();
  return out;
}
const wait = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

describe('the mark of a read with no action', () => {
  it('is on each timer read after the last action, and not on the first load', async () => {
    await openPage(ACTIVE);
    expect(marks()).toEqual([false]);
    // The bell reads each 15 s, so one timer read still reports the last action.
    await wait(15_000);
    expect(marks()).toEqual([false]);
    await wait(60_000);
    expect(marks()).toEqual([true, true, true, true]);
  });

  it('is not on a read after a click, and comes back after it', async () => {
    await openPage(ACTIVE);
    await wait(60_000);
    marks();
    await act(async () => void fireEvent.click(screen.getByRole('button', { name: 'Read again' })));
    expect(marks()).toEqual([false]);
    await wait(60_000);
    expect(marks()).toEqual([false, true, true, true]);
  });

  it.each(['pointerDown', 'pointerMove', 'touchMove', 'wheel', 'keyDown', 'input', 'popState'] as const)(
    'is not on the next timer read after %s',
    async (action) => {
      await openPage(ACTIVE);
      await wait(60_000);
      marks();
      fireEvent[action](action === 'popState' ? window : document.body);
      await wait(15_000);
      expect(marks()).toEqual([false]);
    },
  );

  it('stays when the browser, and not the visitor, starts something', async () => {
    await openPage(ACTIVE);
    await wait(60_000);
    marks();
    fireEvent.focus(window);
    fireEvent(document, new Event('visibilitychange'));
    fireEvent(window, new Event('online'));
    await wait(15_000);
    expect(marks()).toEqual([true]);
  });

  it('is never on a write', async () => {
    await openPage(ACTIVE);
    await wait(60_000);
    vi.mocked(fetch).mockClear();
    await act(async () => void (await ackEvents(['ev-1'])));
    const write = vi.mocked(fetch).mock.calls.find(([, init]) => init?.method === 'POST');
    expect(write?.[1]?.headers).toBeDefined();
    expect(write?.[1]?.headers).not.toHaveProperty(MARK);
  });

  it.each([
    ['a real deployment and the replay demo', NO_COPY],
    ['a page that does not know its form yet', { mode: 'unknown', copy: 'unknown', endsAt: null } as DemoCopy],
  ])('is never on a read of %s', async (_name, copy) => {
    await openPage(copy);
    await wait(10 * 60_000);
    const seen = marks();
    expect(seen.length).toBeGreaterThan(30);
    expect(seen).not.toContain(true);
  });

  it('stops when the demo has no copies any more', async () => {
    await openPage(ACTIVE);
    await wait(60_000);
    await act(async () => setDemoCopy(NO_COPY));
    marks();
    await wait(60_000);
    expect(marks()).not.toContain(true);
  });

  it('has the name that the server reads', () => {
    expect(readFileSync('../soc_ai/demo/limits.py', 'utf8')).toContain(`NO_ACTION_HEADER = "${MARK}"`);
  });
});
