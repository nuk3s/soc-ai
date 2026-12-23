// Review of lane D, finding 8: the header sentence of the Backtest page
// counted the list of the window. A window with no backtest read "No
// backtest yet." above the report of a stored backtest. The sentence now
// states the window of its count.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Health } from '../lib/api';
import type { Backtest as BacktestData, BacktestRunSummary } from '../lib/types';

const OLD_RUN: BacktestRunSummary = {
  backtest_id: 'bt-old',
  status: 'complete',
  started_at: '2026-12-01T10:00:00Z',
  finished_at: '2026-12-01T10:20:00Z',
} as BacktestRunSummary;

// The server keeps the runs that started in the window: none in a window
// that the stored run is older than.
const getBacktestRunsMock = vi.hoisted(() =>
  vi.fn(async (_limit?: number, opts?: { since?: string }) =>
    opts?.since && Date.parse(opts.since) > Date.parse('2026-12-01T10:00:00Z')
      ? { runs: [], total: 0 }
      : { runs: [OLD_RUN], total: 1 },
  ),
);

const UP = { ok: true, detail: 'ok', state: 'ok' };

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getBacktest: vi.fn(async () => ({ active: false, backtest_id: null }) as unknown as BacktestData),
  getBacktestById: vi.fn(),
  getBacktestRuns: getBacktestRunsMock,
  getHealth: vi.fn(async () => ({ es: UP, llm: UP, so: UP }) as Health),
}));

import { Backtest, backtestsSentence } from './Backtest';

const sentence = () => screen.getByTestId('backtest-header-sentence').textContent;

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Backtest />
    </MemoryRouter>,
  );
}

describe('the header sentence of the Backtest page', () => {
  it('states the window of its count when the list has a window', async () => {
    renderAt('/backtest?range=24h');
    await waitFor(() => expect(getBacktestRunsMock).toHaveBeenCalled());
    await waitFor(() => expect(sentence()).toBe('No backtest in the last 24 hours.'));
  });

  it('states the stored count at any age with no window', async () => {
    // NEGATIVE CONTROL: the default list reads every age.
    renderAt('/backtest');
    await waitFor(() => expect(sentence()).toBe('1 stored backtest.'));
  });

  it('counts the total of the server, past the limit of the read', () => {
    const runs = Array.from({ length: 20 }, (_, i) => ({ ...OLD_RUN, backtest_id: `bt-${i}` }));
    expect(backtestsSentence(runs, { total: 31 })).toBe('31 stored backtests.');
    expect(backtestsSentence(runs, { total: 31, windowWords: 'last 7 days' })).toBe(
      '31 backtests in the last 7 days.',
    );
    expect(backtestsSentence([], { windowWords: 'last 7 days' })).toBe('No backtest in the last 7 days.');
    expect(backtestsSentence([])).toBe('No backtest yet.');
    // An older server sends no total: the count of the read stands.
    expect(backtestsSentence(runs)).toBe('20 or more stored backtests.');
  });
});
