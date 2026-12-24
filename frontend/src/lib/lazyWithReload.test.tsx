// lazyWithReload repairs an open tab after a deploy with ONE reload, and never
// reloads a page again and again. The earlier rule cleared its mark with each
// chunk that loaded, so one refused chunk beside a loaded one reloaded the page
// of the busy demo without end (17 reloads in 20 s).
//
// window.location.reload is spy-able here because the vitest environment is
// happy-dom (jsdom's Location is WHATWG-unforgeable, see vite.config.ts).
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Suspense } from 'react';
import type { ComponentType } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PART_LOAD, PART_SENTENCE } from '../components/ErrorBoundary';

const MARK = 'socai-chunk-reload';
const WAIT = 300_000;

let reload: ReturnType<typeof vi.fn>;
let now: number;

beforeEach(() => {
  sessionStorage.clear();
  now = 1_900_000_000_000;
  vi.spyOn(Date, 'now').mockImplementation(() => now);
  reload = vi.fn();
  vi.spyOn(window.location, 'reload').mockImplementation(reload);
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const gone = () => Promise.reject(new TypeError('Failed to fetch dynamically imported module'));
const good = () => Promise.resolve({ default: () => <div>screen loaded</div> });

/** A new page of the same tab: the module starts again and the storage stays. */
async function openPage(...importers: (() => Promise<{ default: ComponentType }>)[]) {
  vi.resetModules();
  const { lazyWithReload } = await import('./lazyWithReload');
  const parts = importers.map((i) => lazyWithReload(i));
  return render(
    <div>
      <p>the rest of the console</p>
      {parts.map((Part, i) => (
        <Suspense key={i} fallback={<div>loading</div>}>
          <Part />
        </Suspense>
      ))}
    </div>,
  );
}

function refusedWith(status: number, name = '/app/assets/Alerts-x.js') {
  vi.spyOn(performance, 'getEntriesByType').mockReturnValue([
    { name: `http://127.0.0.1${name}`, responseStatus: status } as unknown as PerformanceEntry,
  ]);
}

describe('lazyWithReload', () => {
  it('reloads once at the first failure, and keeps the fallback until the page goes', async () => {
    await openPage(gone, gone);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    expect(sessionStorage.getItem(MARK)).toBe(String(now));
    await act(async () => {});
    // The second refused part of the page starts no reload and shows no state.
    expect(reload).toHaveBeenCalledTimes(1);
    expect(screen.getAllByText('loading')).toHaveLength(2);
    expect(screen.queryByTestId('part-not-loaded')).toBeNull();
  });

  it('shows the state in the place of the part when the new page fails too', async () => {
    const first = await openPage(gone);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    first.unmount();
    now += WAIT - 1;
    await openPage(gone);
    expect(await screen.findByTestId('part-not-loaded')).toHaveTextContent(PART_SENTENCE);
    expect(screen.getByText('the rest of the console')).toBeInTheDocument();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('does not reload without end when one chunk loads and another is refused', async () => {
    for (let page = 0; page < 5; page += 1) {
      const view = await openPage(good, gone);
      await screen.findByText('screen loaded');
      await act(async () => {});
      view.unmount();
      now += 1_000;
    }
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('keeps the mark when a chunk loads', async () => {
    sessionStorage.setItem(MARK, String(now));
    await openPage(good);
    expect(await screen.findByText('screen loaded')).toBeInTheDocument();
    expect(sessionStorage.getItem(MARK)).toBe(String(now));
  });

  it('reloads once again after the time, for the next deploy', async () => {
    sessionStorage.setItem(MARK, String(now));
    now += WAIT;
    await openPage(gone);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    expect(sessionStorage.getItem(MARK)).toBe(String(now));
  });

  it('reads the mark of the earlier console as expired', async () => {
    sessionStorage.setItem(MARK, '1');
    await openPage(gone);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  });

  it.each([503, 429])('does not reload at all when the server refused a file with %i', async (status) => {
    refusedWith(status);
    await openPage(gone);
    expect(await screen.findByTestId('part-not-loaded')).toBeInTheDocument();
    expect(reload).not.toHaveBeenCalled();
  });

  it.each([
    [404, '/app/assets/Alerts-x.js'],
    [200, '/app/assets/Alerts-x.js'], // the page of the console in place of a file that is gone
    [503, '/api/v1/needs-you'], // a busy call is not a refused file
  ])('reloads once after a %i of %s', async (status, name) => {
    refusedWith(status, name);
    await openPage(gone);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
  });

  it('loads the page at a press, and the new page starts no reload of its own', async () => {
    refusedWith(503);
    const view = await openPage(gone);
    await userEvent.click(await screen.findByRole('button', { name: PART_LOAD }));
    expect(reload).toHaveBeenCalledTimes(1);
    view.unmount();
    refusedWith(200);
    await openPage(gone);
    expect(await screen.findByTestId('part-not-loaded')).toBeInTheDocument();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it.each(['getItem', 'setItem'] as const)('does not reload when %s of the storage throws, and the button works', async (call) => {
    vi.stubGlobal('sessionStorage', {
      getItem: () => null,
      setItem: () => {},
      [call]: () => {
        throw new Error('storage off');
      },
    });
    await openPage(gone);
    const button = await screen.findByRole('button', { name: PART_LOAD });
    expect(reload).not.toHaveBeenCalled();
    await userEvent.click(button);
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('keeps the text of a text part readable', async () => {
    sessionStorage.setItem(MARK, String(now));
    vi.resetModules();
    const { lazyWithReload } = await import('./lazyWithReload');
    const Text = lazyWithReload<ComponentType<{ children: string }>>(gone);
    render(
      <Suspense fallback="loading">
        <Text>The answer of the model.</Text>
      </Suspense>,
    );
    expect(await screen.findByText('The answer of the model.')).toBeInTheDocument();
    expect(screen.getByTestId('part-not-loaded')).toBeInTheDocument();
  });
});
