// L5 (review 2026-11-12): the tab read "15 live" while 7 query analytics read
// "live, blind on the last run" and 4 baseline analytics scored no host.
import { describe, expect, it } from 'vitest';
import type { HuntCatalog } from './api';
import { liveCoverage, liveCoverageWords } from './analyticRuns';

const NOW = Date.now();
const ago = (ms: number) => new Date(NOW - ms).toISOString();

const CATALOG = {
  specs: [
    { id: 'q-measures', evaluator: 'match', blind: false },
    { id: 'q-blind', evaluator: 'match', blind: true },
    { id: 'p-scored', evaluator: 'profile', coverage: { measured: 3, learning: 0, blind: 1, not_applicable: 0 } },
    { id: 'p-unscored', evaluator: 'profile', coverage: { measured: 0, learning: 0, blind: 0, not_applicable: 0 } },
  ],
  sweeps_enabled: true,
  last_sweep_at: ago(600_000),
  prior_sweeps_enabled: true,
  last_prior_run_at: ago(600_000),
} as unknown as HuntCatalog;

const row = (id: string, evaluator: string, status = 'live') => ({ id, evaluator, status });

describe('liveCoverage', () => {
  it('counts the measuring and the blind live analytics from the row run state', () => {
    const c = liveCoverage(
      [
        row('q-measures', 'match'),
        row('q-blind', 'match'),
        row('p-scored', 'profile'),
        row('p-unscored', 'profile'),
        // A shadow analytic is no live analytic.
        row('q-blind', 'match', 'shadow'),
      ],
      CATALOG,
    );
    expect(c).toEqual({ live: 4, measuring: 2, blind: 1, unmeasured: 1, failed: 0, notRunning: 0 });
    expect(liveCoverageWords(c, true)).toBe('4 live (2 measuring, 1 blind, 1 measured no host)');
  });

  // O15 (browser walk 2026-11-23): the tab read "20 live (10 measuring, 10
  // blind)" and the doctor read "8 live analytics were blind on their last
  // sweep". The doctor counts the live query analytics whose last sweep found
  // no document. The tab also counted 2 baseline analytics that the profile
  // sweep scored against no host: the word of their row is "measured no host".
  it('counts as blind the live analytics of the doctor rule, and names the unscored ones apart', () => {
    const specs = [
      ...Array.from({ length: 10 }, (_, i) => ({ id: `q-ok-${i}`, evaluator: 'match', blind: false })),
      ...Array.from({ length: 8 }, (_, i) => ({ id: `q-blind-${i}`, evaluator: 'match', blind: true })),
      ...Array.from({ length: 2 }, (_, i) => ({
        id: `p-none-${i}`,
        evaluator: 'profile',
        coverage: { measured: 0, learning: 0, blind: 0, not_applicable: 0 },
      })),
    ];
    const catalog = { ...CATALOG, specs } as unknown as HuntCatalog;
    const c = liveCoverage(
      specs.map((s) => row(s.id, s.evaluator)),
      catalog,
    );
    // The doctor rule: a live query analytic whose last sweep was blind.
    const doctor = specs.filter((s) => s.evaluator === 'match' && 'blind' in s && s.blind).length;
    expect(c.blind).toBe(doctor);
    expect(liveCoverageWords(c, true)).toBe('20 live (10 measuring, 8 blind, 2 measured no host)');
  });

  it('states no part for the unscored analytics when there is none', () => {
    // NEGATIVE CONTROL: the line keeps its two standing parts.
    const c = liveCoverage([row('q-measures', 'match'), row('q-blind', 'match')], CATALOG);
    expect(c.unmeasured).toBe(0);
    expect(liveCoverageWords(c, true)).toBe('2 live (1 measuring, 1 blind)');
  });

  it('counts a live analytic whose loop is off as not running', () => {
    // NEGATIVE CONTROL: a loop that is off never reads as measuring.
    const off = { ...CATALOG, sweeps_enabled: false } as HuntCatalog;
    const c = liveCoverage([row('q-measures', 'match')], off);
    expect(liveCoverageWords(c, true)).toBe('1 live (0 measuring, 0 blind, 1 not running)');
    expect(liveCoverageWords(c, false)).toBe('1 live');
  });
});
