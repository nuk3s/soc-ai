// The fold of the Analytics panel on Status (panel of 1.6.2, O10).
//
// The 18 rows of the panel drowned the state of the automatic work. The rows
// and their words are now in one closed fold. A fold can hide an analytic that
// failed or that is blind, so its line counts each of them, and the state of
// the two sweeps stays outside. The host page links to #catalog, and the link
// opens the fold and scrolls to the panel.
//
// The rows themselves have their own suite: Operate.catalog.test.tsx.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHuntCatalog: vi.fn(),
  getAnalyticHits: vi.fn(),
}));
vi.mock('../lib/scrollSettled', () => ({ scrollIntoViewSettled: vi.fn(() => () => undefined) }));

import { getAnalyticHits, getHuntCatalog, type HuntCatalog, type HuntCatalogSpec } from '../lib/api';
import { scrollIntoViewSettled } from '../lib/scrollSettled';
import { HuntCatalogPanel } from './HuntCatalogPanel';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

function spec(id: string, over: Partial<HuntCatalogSpec> = {}): HuntCatalogSpec {
  return {
    id,
    title: `Analytic ${id}`,
    level: 'medium',
    scope_kind: 'host',
    evaluator: 'match',
    coverage: null,
    attack: [],
    last_swept_at: iso(HOUR),
    last_fired_at: null,
    blind: false,
    last_error: null,
    sweeps_24h: 24,
    fired_24h: 0,
    fresh_24h: 0,
    already_handled_24h: 0,
    shadow_24h: 0,
    undecided_docs: 0,
    unattributed_docs: 0,
    truncated_docs: 0,
    ...over,
  };
}

const coverage = (measured: number, learning: number) => ({
  last_run_at: iso(HOUR),
  measured,
  learning,
  blind: 0,
  not_applicable: 0,
  fired: 0,
  shadow: false,
});

const profile = (id: string, measured: number, learning: number, over: Partial<HuntCatalogSpec> = {}) =>
  spec(id, { evaluator: 'profile', coverage: coverage(measured, learning), ...over });

const catalog = (specs: HuntCatalogSpec[], over: Partial<HuntCatalog> = {}): HuntCatalog => ({
  specs,
  sweeps_enabled: true,
  sweep_interval_minutes: 60,
  sweep_window_minutes: 1440,
  last_sweep_at: iso(HOUR),
  prior_sweeps_enabled: true,
  last_prior_run_at: iso(HOUR),
  ...over,
});

const CLEAN = [spec('a'), spec('b'), profile('c', 4, 0)];

const mount = (path = '/operate') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <HuntCatalogPanel />
    </MemoryRouter>,
  );

const fold = () => screen.findByTestId('catalog-rows');
const line = async () => within(await fold()).getByTestId('catalog-rows-line').textContent;

beforeEach(() => {
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue(catalog(CLEAN));
  vi.mocked(getAnalyticHits)
    .mockReset()
    .mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } });
  vi.mocked(scrollIntoViewSettled).mockClear();
});

describe('the fold of the Analytics panel', () => {
  it('is closed on load, holds the rows and the words, and states the total', async () => {
    mount();
    const box = await fold();
    expect(box).not.toHaveAttribute('open');
    expect(within(box).getAllByRole('listitem', { hidden: true })).toHaveLength(3);
    expect(within(box).getByTestId('catalog-words')).toBeInTheDocument();
    // Nothing waits, so the line holds the total only.
    expect(await line()).toBe('Show 3 analytics');
    // The sweep line and the links stay in view.
    expect(box.contains(screen.getByText('Sweeps on'))).toBe(false);
    expect(box.contains(screen.getByRole('link', { name: 'Open analytic hits' }))).toBe(false);
    expect(scrollIntoViewSettled).not.toHaveBeenCalled();
  });

  it('counts each analytic that needs an operator, once', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      catalog([
        ...CLEAN,
        spec('failed', { last_error: 'ConnectionError' }),
        profile('failed-profile', 0, 0, { last_error_text: 'soc-ai could not read the grid.' }),
        spec('blind-1', { blind: true }),
        spec('blind-2', { blind: true }),
        profile('no-host', 0, 0),
        profile('unscored', 0, 9),
        spec('undecided', { undecided_docs: 40, truncated_docs: 2 }),
        spec('unattributed', { unattributed_docs: 12 }),
      ]),
    );
    mount();
    expect(await line()).toBe(
      'Show 11 analytics · 2 failed · 2 blind on the last sweep · 1 measured no host · 1 scored no host' +
        ' · 2 with events that soc-ai could not count',
    );
  });

  // The run state of an analytic reads "off" when the scheduler is off, so a
  // count from it hid a red row and an amber row of a sweep by hand.
  it('counts a failed and a blind analytic with the sweeps off', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      catalog([spec('failed', { last_error: 'ConnectionError' }), spec('blind', { blind: true })], {
        sweeps_enabled: false,
      }),
    );
    mount();
    expect(await line()).toBe('Show 2 analytics · 1 failed · 1 blind on the last sweep');
  });

  it('keeps a failed profile sweep outside the fold, once', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      catalog([...CLEAN, spec('d', { evaluator: 'model', coverage: coverage(4, 0) })], {
        prior_sweep_health: {
          last_outcome: 'failed',
          last_run_at: iso(HOUR),
          runs_24h: 24,
          failed_24h: 24,
          last_error_text: 'soc-ai could not read the grid.',
        } as HuntCatalog['prior_sweep_health'],
      }),
    );
    mount();
    const box = await fold();
    // getBy throws on a second copy.
    const state = screen.getByTestId('profile-sweep-state');
    expect(state).toHaveTextContent('Profile sweep:');
    expect(box.contains(state)).toBe(false);
  });

  it('says outside the fold that the profile sweep is off', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(catalog(CLEAN, { prior_sweeps_enabled: false }));
    const first = mount();
    const box = await fold();
    const state = screen.getByTestId('profile-sweep-state');
    expect(state.textContent).toBe('The profile sweep is off.');
    expect(box.contains(state)).toBe(false);
    first.unmount();

    // With no analytic of the profile sweep, its state is no news.
    vi.mocked(getHuntCatalog).mockResolvedValue(catalog([spec('a')], { prior_sweeps_enabled: false }));
    mount();
    await fold();
    expect(screen.queryByTestId('profile-sweep-state')).toBeNull();
  });

  it('opens at #catalog and scrolls to the panel', async () => {
    mount('/operate#catalog');
    expect(await fold()).toHaveAttribute('open');
    expect(await line()).toBe('Hide 3 analytics');
    // The scroll starts in an effect. On a loaded runner the effect runs after
    // the render that the two waits above can see.
    await waitFor(() => expect(scrollIntoViewSettled).toHaveBeenCalledWith('catalog'));
  });
});

describe('the fold of the Analytics panel over a poll', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it('stays open after the 5-minute read', async () => {
    mount();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    fireEvent.click(screen.getByTestId('catalog-rows-line'));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(screen.getByTestId('catalog-rows')).toHaveAttribute('open');
    vi.mocked(getHuntCatalog).mockResolvedValue(catalog([...CLEAN, spec('new')]));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300_000);
    });
    expect(getHuntCatalog).toHaveBeenCalledTimes(2);
    expect(screen.getByTestId('catalog-rows')).toHaveAttribute('open');
    expect(screen.getByTestId('catalog-rows-line').textContent).toBe('Hide 4 analytics');
  });
});
