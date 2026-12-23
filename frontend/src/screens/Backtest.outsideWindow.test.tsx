// Dogfood 2026-12-15: under a window that holds no backtest, the header read
// "No backtest in the window 2026-09-01 00:00 to 2026-10-01 00:00 UTC." and
// the list was empty, but the report of the backtest of 2026-10-01 12:34
// stayed on the page with no word on its time. The page also named one thing
// two ways: "backtests" in the header and "runs" in the list line.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Health } from '../lib/api';
import type { Backtest as BacktestData, BacktestRunSummary } from '../lib/types';

const NEWEST: BacktestRunSummary = {
  backtest_id: 'bt-newest',
  status: 'complete',
  started_at: '2026-10-01T12:20:00Z',
  finished_at: '2026-10-01T12:34:19Z',
} as BacktestRunSummary;

// The server keeps the runs that started in the window.
const getBacktestRunsMock = vi.hoisted(() =>
  vi.fn(async (_limit?: number, opts?: { since?: string; until?: string }) => {
    const at = Date.parse('2026-10-01T12:20:00Z');
    const inside =
      (!opts?.since || Date.parse(opts.since) <= at) && (!opts?.until || Date.parse(opts.until) >= at);
    return inside ? { runs: [NEWEST], total: 1 } : { runs: [], total: 0 };
  }),
);

const UP = { ok: true, detail: 'ok', state: 'ok' };

/** GET /backtest: the newest stored backtest, with its report. */
const STORED = {
  active: false,
  backtest_id: 'bt-newest',
  total: 2,
  replayed: 2,
  failed: 0,
  finished_at: '2026-10-01T12:34:19Z',
  current: null,
  note: null,
  params: { window_days: 14, sample_size: 2, min_severity: null },
  status: 'complete',
  sampled: 2,
  results: {
    metrics: {
      agreement_rate: 0.5,
      fp_agreement_rate: 0.5,
      fp_reduction: 0.5,
      missed_tp: 0,
      n_needs_more_info: 0,
      counts: { total: 2, decided: 2, human_tp: 0, human_fp: 2, human_fp_decided: 2, agreements: 1, fp_cleared: 1 },
    },
    confusion: {},
    missed_tp_rows: [],
    rows: [],
    caveat: '',
  },
} as unknown as BacktestData;

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getBacktest: vi.fn(async () => STORED),
  getBacktestById: vi.fn(),
  getBacktestRuns: getBacktestRunsMock,
  getHealth: vi.fn(async () => ({ es: UP, llm: UP, so: UP }) as Health),
}));

import { Backtest } from './Backtest';

const OLD_WINDOW = '/backtest?range=custom&from=2026-09-01T00:00:00.000Z&to=2026-10-01T00:00:00.000Z';

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Backtest />
    </MemoryRouter>,
  );
}

describe('the report of a backtest outside the window of the list', () => {
  it('states that the report is outside the window, with its time', async () => {
    renderAt(OLD_WINDOW);
    const line = await screen.findByTestId('backtest-outside-window');
    expect(line).toHaveTextContent(
      'The report below is outside the window. It is the newest backtest, from 2026-10-01 12:34 UTC.',
    );
  });

  it('states nothing about the window for a report inside it', async () => {
    // NEGATIVE CONTROL: the window holds the backtest of the report.
    renderAt('/backtest?range=custom&from=2026-09-01T00:00:00.000Z&to=2026-10-02T00:00:00.000Z');
    await waitFor(() => expect(getBacktestRunsMock).toHaveBeenCalled());
    await screen.findByTestId('backtest-header-sentence');
    await waitFor(() =>
      expect(screen.getByTestId('backtest-header-sentence')).toHaveTextContent('1 backtest in the'),
    );
    expect(screen.queryByTestId('backtest-outside-window')).toBeNull();
  });

  it('states nothing about the window with no window', async () => {
    // NEGATIVE CONTROL: the default list holds every age.
    renderAt('/backtest');
    await waitFor(() => expect(screen.getByTestId('backtest-header-sentence')).toHaveTextContent('1 stored backtest.'));
    expect(screen.queryByTestId('backtest-outside-window')).toBeNull();
  });

  it('names the list "backtests" as the header does', async () => {
    renderAt(OLD_WINDOW);
    const box = await screen.findByTestId('backtest-window');
    expect(box).toHaveTextContent('The list holds the backtests of the');
    expect(box).not.toHaveTextContent('runs');
    renderAt('/backtest');
    expect(await screen.findByText('The list holds the backtests of every age.')).toBeInTheDocument();
  });
});
