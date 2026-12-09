// Walk 4 (2026-12-07, shell-y8): line 2 of the Backtest header was a generic
// explainer. It states the count of the stored backtests. The time of the
// newest is in the report line and in Past runs.
import { describe, expect, it } from 'vitest';
import type { BacktestRunSummary } from '../lib/types';
import { backtestsSentence } from './Backtest';

const run = (at: string): BacktestRunSummary =>
  ({ backtest_id: at, status: 'complete', started_at: at, finished_at: at }) as BacktestRunSummary;

describe('line 2 of the Backtest header', () => {
  it('states the count of the stored backtests', () => {
    expect(backtestsSentence([run('2026-10-01T12:34:00Z'), run('2026-09-01T00:00:00Z')])).toBe('2 stored backtests.');
    expect(backtestsSentence([run('2026-10-01T12:34:00Z')])).toBe('1 stored backtest.');
  });

  // NEGATIVE CONTROL: the read holds 20 backtests at most, so a full read
  // states no exact count.
  it('states no exact count for a full read', () => {
    const runs = Array.from({ length: 20 }, () => run('2026-10-01T12:34:00Z'));
    expect(backtestsSentence(runs)).toBe('20 or more stored backtests.');
    expect(backtestsSentence(runs.slice(1))).toBe('19 stored backtests.');
  });

  it('states no count before a read and none for an empty store', () => {
    expect(backtestsSentence(null)).not.toMatch(/\d/);
    expect(backtestsSentence([])).toBe('No backtest yet.');
  });
});
