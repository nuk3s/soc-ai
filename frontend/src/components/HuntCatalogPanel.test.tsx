// 1.5.1 renamed this panel and gave every row its tier and its status. One
// analytic is one detection logic, and the word "spec" left every screen with
// it. Without the status a retired analytic and a quiet live one render the
// same row of zeros.
//
// The panel keeps the operator's question, "does this analytic run and what
// can it see". The Analytics tab on Hunts answers the analyst's question,
// "what did it find". The foot link is what joins the two.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHuntCatalog: vi.fn(),
}));

import { getHuntCatalog, type HuntCatalog, type HuntCatalogSpec } from '../lib/api';
import { CHIP_HELD_BY_SYSTEM } from '../lib/tooltips';
import { HuntCatalogPanel } from './HuntCatalogPanel';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const SPEC: HuntCatalogSpec = {
  id: 'lateral-psexec-service-install',
  title: 'Remote service installed over SMB',
  level: 'medium',
  scope_kind: 'host',
  evaluator: 'match',
  coverage: null,
  attack: ['T1569.002'],
  last_swept_at: iso(HOUR),
  last_fired_at: iso(2 * HOUR),
  blind: false,
  last_error: null,
  sweeps_24h: 24,
  fired_24h: 3,
  fresh_24h: 1,
  already_handled_24h: 2,
  shadow_24h: 0,
  undecided_docs: 0,
  unattributed_docs: 0,
  truncated_docs: 0,
};

const CATALOG: HuntCatalog = {
  specs: [SPEC],
  sweeps_enabled: true,
  sweep_interval_minutes: 60,
  sweep_window_minutes: 1440,
  last_sweep_at: iso(HOUR),
};

const mount = () =>
  render(
    <MemoryRouter>
      <HuntCatalogPanel />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue(CATALOG);
});

describe('HuntCatalogPanel', () => {
  it('is titled Analytics', async () => {
    mount();
    expect(await screen.findByText('Analytics')).toBeTruthy();
  });

  it('puts the tier and the status on every row', async () => {
    mount();
    const row = (await screen.findByText(SPEC.title)).closest('li')!;
    // The fixture carries neither field. A shipped analytic with no state row
    // is shipped and live, which is the backend's default for the catalog.
    expect(within(row).getByText('shipped with soc-ai')).toBeTruthy();
    expect(within(row).getByText('live')).toBeTruthy();
  });

  it('reads the status a local analytic in shadow carries', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [{ ...SPEC, id: 'local-x', tier: 'local', status: 'shadow' }],
    });
    mount();
    const row = (await screen.findByText(SPEC.title)).closest('li')!;
    expect(within(row).getByText('written here')).toBeTruthy();
    expect(within(row).getByText('shadow')).toBeTruthy();
    expect(within(row).queryByText('live')).toBeNull();
  });

  // The sweep writes an observation, and the observation is an analytic hit.
  // "Open catalog hunts" named a hunt row the sweep no longer writes.
  it('links to the Analytics tab beside the analytic hits link', async () => {
    mount();
    await screen.findByText(SPEC.title);
    expect(screen.getByText('Open the Analytics tab').closest('a')!.getAttribute('href')).toBe(
      '/hunts?tab=analytics',
    );
    expect(screen.getByText('Open analytic hits').closest('a')!.getAttribute('href')).toBe(
      '/hunts?tab=analytics#analytic-hits',
    );
    expect(screen.queryByText('Open catalog hunts')).toBeNull();
  });
});

// HHC2-20 with term T-17: a count of what a sweep read is a count of events.
it.each([
  ['undecided', { undecided_docs: 40 }, 'found 40 events that match'],
  ['unattributed', { unattributed_docs: 40 }, 'matched 40 events that it could not group'],
  ['truncated', { truncated_docs: 40 }, '40 events are in scopes'],
])('names events in the hover of the %s chip', async (word, over, words) => {
  vi.mocked(getHuntCatalog).mockResolvedValue({ ...CATALOG, specs: [{ ...SPEC, ...over }] });
  mount();
  const title = (await screen.findByText(`40 ${word}`)).closest('[title]')!.getAttribute('title');
  expect(title).toContain(words);
  expect(title).not.toMatch(/document/i);
});

// F2, RH14, H5. The Operate panel said "live" on analytics no sweep had run,
// showed "live" and "shadow" on one profile row, and printed "blind 489" on a
// 336-host estate with no word on the cap.
describe('HuntCatalogPanel run state', () => {
  const PROFILE: HuntCatalogSpec = {
    ...SPEC,
    id: 'prior-hypervisor-novel-served-port',
    title: 'A hypervisor serves a new port',
    evaluator: 'profile',
    status: 'live',
    coverage: {
      last_run_at: iso(HOUR / 6),
      measured: 11,
      learning: 0,
      blind: 489,
      not_applicable: 0,
      fired: 0,
      shadow: true,
      recent_cap: 500,
      capped: true,
    },
  };

  it('says live, not running on a match analytic when the sweeps are off', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [SPEC, PROFILE],
      sweeps_enabled: false,
      last_sweep_at: null,
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    const match = (await screen.findByText(SPEC.title)).closest('li')!;
    expect(within(match).getByText('live, not running')).toBeTruthy();
    const profile = screen.getByText(PROFILE.title).closest('li')!;
    expect(within(profile).getByText('live')).toBeTruthy();
  });

  it('lists a model analytic with the profile sweep, which runs it', async () => {
    const model: HuntCatalogSpec = {
      ...PROFILE,
      id: 'model-cross-plane-silence',
      title: 'One telemetry plane of a machine goes silent',
      evaluator: 'model',
      status: 'shadow',
    };
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [SPEC, model],
      sweeps_enabled: false,
      last_sweep_at: null,
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    // A learned detector reads no stored profile, so it has its own group.
    const group = await screen.findByTestId('detector-group');
    expect(group.textContent).toContain('Method: learned · 1');
    expect(screen.queryByText(/Method: baseline/)).toBeNull();
    // The legend still defines the words on the row.
    expect(screen.getByTestId('profile-legend')).toBeTruthy();
    const row = screen.getByText(model.title).closest('li')!;
    // The profile sweep runs, so the status reads without "not running".
    expect(within(row).getByTestId('status-dot').textContent).toBe('shadow');
  });

  it('lists the profile analytics and the learned detectors under two labels', async () => {
    const model: HuntCatalogSpec = {
      ...PROFILE,
      id: 'model-logon-chain',
      title: 'A logon chain the network model has not seen',
      evaluator: 'model',
      status: 'shadow',
    };
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [SPEC, PROFILE, model],
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    expect(await screen.findByText(/Method: baseline · 1/)).toBeTruthy();
    const group = screen.getByTestId('detector-group');
    expect(group.textContent).toContain('Method: learned · 1');
    expect(group.textContent).toContain('counts are detector-host evaluations');
    // One legend for both groups.
    expect(screen.getAllByTestId('profile-legend')).toHaveLength(1);
    expect(screen.getByText(model.title)).toBeTruthy();
    expect(screen.getByText(PROFILE.title)).toBeTruthy();
  });

  it('reads the shadow marker from the status, not the trail', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [PROFILE],
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    expect(within(row).getByText('live')).toBeTruthy();
    expect(within(row).queryByText('shadow')).toBeNull();
  });

  // N4 of the 2026-10-05 verification. Operate showed a held analytic with
  // the same "shadow" chip as an analyst's shadow. The Analytics tab said
  // "held by soc-ai" for the same three analytics.
  it('marks an analytic soc-ai holds in shadow apart from an analyst shadow', async () => {
    const REASON = 'The analytic wrote 18 hits in 24 hours. Its fire budget is 3 a day.';
    const held = {
      ...PROFILE,
      id: 'profile-held',
      title: 'A held profile analytic',
      status: 'shadow',
      held_by_system: REASON,
    };
    const chosen = {
      ...PROFILE,
      id: 'profile-chosen',
      title: 'A profile analytic an analyst put in shadow',
      status: 'shadow',
      held_by_system: null,
    };
    const heldMatch = {
      ...SPEC,
      id: 'match-held',
      title: 'A held match analytic',
      status: 'shadow',
      held_by_system: REASON,
    };
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [heldMatch, held, chosen],
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    const heldRow = (await screen.findByText(held.title)).closest('li')!;
    const chip = within(heldRow).getByTestId('catalog-held-profile-held');
    expect(chip.textContent).toBe('Paused by soc-ai');
    expect(chip.title).toBe(`${CHIP_HELD_BY_SYSTEM} ${REASON}`);
    // The status stays. The amber "shadow" chip of an analyst's shadow goes.
    expect(within(heldRow).getAllByText('shadow')).toHaveLength(1);

    const matchRow = screen.getByText(heldMatch.title).closest('li')!;
    expect(within(matchRow).getByTestId('catalog-held-match-held')).toBeTruthy();

    // Negative control: an analyst's shadow keeps its chip and gets no hold.
    const chosenRow = screen.getByText(chosen.title).closest('li')!;
    expect(within(chosenRow).queryByText('Paused by soc-ai')).toBeNull();
    expect(within(chosenRow).getAllByText(/^shadow$/i)).toHaveLength(2);
  });

  it('shows no hold on an analytic that is no longer in shadow', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [{ ...PROFILE, status: 'live', held_by_system: 'an old reason' }],
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    expect(within(row).queryByText('Paused by soc-ai')).toBeNull();
  });

  it('says a coverage at the cap is capped', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [PROFILE],
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    expect(row.textContent).toContain('blind hosts 489 · capped at 500');
  });

  it('says when the profile sweep is off', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [PROFILE],
      prior_sweeps_enabled: false,
      last_prior_run_at: iso(HOUR / 6),
    });
    mount();
    expect(
      await screen.findByText('The profile sweep is off. These analytics do not run.'),
    ).toBeTruthy();
    const row = screen.getByText(PROFILE.title).closest('li')!;
    expect(within(row).getByText('live, not running')).toBeTruthy();
  });
});

// Dogfood 2026-10-19 R5-D3, R5-D4, R5-D5, R5-I3, H1-D2. Status read a green
// "Sweeps on" over nine analytics whose last run failed, "fired 0 · fresh 0 ·
// handled 0" over 24 failed runs, and "live" with zero counts over a profile
// sweep that could not read the grid.
describe('HuntCatalogPanel, failed sweeps', () => {
  const FAILED_SPEC: HuntCatalogSpec = {
    ...SPEC,
    last_swept_at: iso(13 * 60_000),
    last_fired_at: null,
    fired_24h: 0,
    fresh_24h: 0,
    already_handled_24h: 0,
    sweeps_24h: 25,
    failed_24h: 24,
    last_error: 'precondition: ConnectionError(Cannot connect to host 192.0.2.10:9200)',
    last_error_text: 'soc-ai could not connect to the grid.',
    failing_since: iso(4 * 24 * HOUR),
  };
  const PROFILE: HuntCatalogSpec = {
    ...SPEC,
    id: 'prior-hypervisor-novel-served-port',
    title: 'A hypervisor serves a new port',
    evaluator: 'profile',
    last_error: null,
    coverage: {
      last_run_at: iso(3 * HOUR),
      measured: 0,
      learning: 0,
      blind: 0,
      not_applicable: 0,
      fired: 0,
      shadow: false,
    },
  };
  const DOWN: HuntCatalog = {
    ...CATALOG,
    last_sweep_at: iso(13 * 60_000),
    specs: [FAILED_SPEC],
    sweep_health: {
      last_run_at: iso(13 * 60_000),
      last_outcome: 'failed',
      last_error_text: 'soc-ai could not connect to the grid.',
      runs_24h: 25,
      failed_24h: 25,
      failing_since: iso(4 * 24 * HOUR),
      counted_since: null,
    },
  };

  it('reads the tag as failed, never the green "Sweeps on"', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(DOWN);
    mount();
    expect(await screen.findByText('Sweeps on, last sweep failed')).toBeTruthy();
    expect(screen.queryByText('Sweeps on')).toBeNull();
    expect(screen.getByTestId('catalog-sweep-result').textContent).toBe(
      'Last sweep failed 13m ago. soc-ai could not connect to the grid. ' +
        '25 of 25 sweeps failed in 24 h. First failure 4d ago.',
    );
  });

  it('counts the failed runs beside the zero counters', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(DOWN);
    mount();
    const row = (await screen.findByText(SPEC.title)).closest('li')!;
    expect(within(row).getByText(/fired 0 · fresh 0 · handled 0 in 24 h · failed 24 of 25 sweeps/)).toBeTruthy();
    const chip = within(row).getByTestId('last-run-failed');
    expect(chip.getAttribute('title')).toBe('soc-ai could not connect to the grid.');
    expect(row.textContent).not.toContain('ConnectionError');
    expect(within(row).getByText('live, last sweep failed')).toBeTruthy();
  });

  it('keeps the green tag for a healthy loop and shows no result line', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      sweep_health: {
        last_run_at: iso(HOUR),
        last_outcome: 'ok',
        runs_24h: 24,
        failed_24h: 0,
      },
    });
    mount();
    expect(await screen.findByText('Sweeps on')).toBeTruthy();
    expect(screen.queryByTestId('catalog-sweep-result')).toBeNull();
  });

  it('says the profile sweep could not read the grid, with the loop result', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [
        {
          ...PROFILE,
          last_error_text: 'The grid did not answer the health check. soc-ai skipped the sweep.',
        },
      ],
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(3 * HOUR),
      prior_sweep_interval_minutes: 60,
      prior_sweep_health: {
        last_run_at: iso(5 * 60_000),
        last_outcome: 'skipped',
        last_error_text: 'The grid did not answer the health check. soc-ai skipped the sweep.',
        runs_24h: 3,
        failed_24h: 2,
        failing_since: iso(2 * HOUR),
        counted_since: iso(3 * HOUR),
      },
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    const chip = within(row).getByTestId('last-run-failed');
    expect(chip.textContent).toContain('Could not read the grid');
    expect(within(row).getByText('live, last sweep failed')).toBeTruthy();
    expect(screen.getByTestId('profile-sweep-state').textContent).toBe(
      'Profile sweep: Last sweep did not run 5m ago. The grid did not answer the health check. ' +
        'soc-ai skipped the sweep. 2 of 3 sweeps did not complete in the last 3 h. First failure 2h ago.',
    );
  });

  it('says a profile run that read no host measured no host', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [PROFILE],
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(5 * 60_000),
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    // The status says it once. The row wore a "Measured no host" chip as
    // well, and the group line counts it once in amber (review shell-r3).
    expect(within(row).getByText('live, measured no host')).toBeTruthy();
    expect(within(row).queryByTestId('profile-unscored')).toBeNull();
    expect(screen.getByTestId('method-baseline').textContent).toContain('· 1 measured no host');
    expect(within(row).queryByTestId('last-run-failed')).toBeNull();
  });

  it('keeps the Unscored chip on a run that read hosts and scored none', async () => {
    // The control of the test above: here the status says "live", so the
    // chip is the one place that states the run scored no host.
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [{ ...PROFILE, coverage: { ...PROFILE.coverage!, measured: 0, blind: 3 } }],
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(5 * 60_000),
    });
    mount();
    const row = (await screen.findByText(PROFILE.title)).closest('li')!;
    expect(within(row).getByTestId('profile-unscored').textContent).toBe('Unscored');
    expect(within(row).queryByText('live, measured no host')).toBeNull();
    expect(screen.queryByTestId('group-waits')).toBeNull();
  });

  it('calls a profile sweep overdue after two intervals with no run', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [{ ...PROFILE, coverage: { ...PROFILE.coverage!, measured: 4 } }],
      prior_sweeps_enabled: true,
      last_prior_run_at: iso(3 * HOUR),
      prior_sweep_interval_minutes: 60,
    });
    mount();
    const state = await screen.findByTestId('profile-sweep-state');
    expect(state.textContent).toBe('Profile sweep overdue. The last sweep completed 3h ago.');
  });

  it('counts a method group with its unit and its retired analytics', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [SPEC, { ...SPEC, id: 'r1', title: 'Retired one', status: 'retired' }],
    });
    mount();
    expect((await screen.findByTestId('method-query')).textContent).toBe(
      'Method: query · 2 analytics, 1 retired · run by the analytic sweep',
    );
  });
});

// The facts of a row had the width of their words, so the counts and the
// times of the rows did not line up, and a marker at the end of a row pushed
// its facts to the left (review 2026-12-06, shell-w6).
describe('HuntCatalogPanel, the columns of a row', () => {
  const widthsOf = (row: HTMLElement) =>
    [...within(row).getByTestId('row-facts').children].map(
      (c) => [...c.classList].find((k) => k.startsWith('w-')) ?? 'none',
    );

  it('gives every swept row the same fixed columns, with or without a marker', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [
        SPEC,
        { ...SPEC, id: 'b', title: 'Second analytic', fired_24h: 120, shadow_24h: 4 },
      ],
    });
    mount();
    const plain = (await screen.findByText(SPEC.title)).closest('li')!;
    const marked = screen.getByText('Second analytic').closest('li')!;
    // The facts block holds level, source, status, counts and two times.
    expect(widthsOf(plain)).toHaveLength(6);
    expect(widthsOf(plain)).not.toContain('none');
    expect(widthsOf(marked)).toEqual(widthsOf(plain));
    // The markers sit under the title and not in the facts.
    const markers = within(marked).getByTestId('row-markers');
    expect(markers.textContent).not.toBe('');
    expect(within(marked).getByTestId('row-facts').textContent).not.toMatch(/shadow/i);
    // Negative control: a row with no marker has an empty marker line.
    expect(within(plain).getByTestId('row-markers').textContent).toBe('');
  });

  it('holds the width of the counts and the times on a row that no sweep reached', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...CATALOG,
      specs: [SPEC, { ...SPEC, id: 'c', title: 'Never swept', last_swept_at: null }],
    });
    mount();
    const plain = (await screen.findByText(SPEC.title)).closest('li')!;
    const never = screen.getByText('Never swept').closest('li')!;
    expect(within(never).getByText('not yet swept').className).toContain('w-[456px]');
    // 212 + 112 + 112 and two gaps of 10 px: the three columns of a swept row.
    expect(widthsOf(plain).slice(3)).toEqual(['w-[212px]', 'w-[112px]', 'w-[112px]']);
  });
});

// Walk 3 (2026-12-06, shell-x6): eleven rows of the query group read
// "fired 0, fresh 0, handled 0 in 24 h". When each swept row counts zero, the
// line of the group states the zeros once.
describe('the zero counts of the query group', () => {
  const ZERO = { fired_24h: 0, fresh_24h: 0, already_handled_24h: 0 };
  const quiet = (n: number, extra: Partial<HuntCatalogSpec> = {}): HuntCatalog => ({
    ...CATALOG,
    specs: Array.from({ length: n }, (_, i) => ({ ...SPEC, ...ZERO, id: `s${i}`, title: `Analytic ${i}`, ...(i === 0 ? extra : {}) })),
  });

  it('states the zeros once in the line of the group', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(quiet(3));
    mount();
    await screen.findByText('Analytic 0');
    expect(screen.getByTestId('method-query-window').textContent).toBe(
      'no analytic fired, and none is fresh or handled, in the last 24 h',
    );
    for (const cell of screen.getAllByTestId('row-counts')) expect(cell.textContent).toBe('');
  });

  // NEGATIVE CONTROL: one row with a count keeps the counts on every row.
  it('keeps the counts on each row when one row counts more than zero', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(quiet(3, { fired_24h: 1 }));
    mount();
    await screen.findByText('Analytic 0');
    expect(screen.getByTestId('method-query-window').textContent).toBe('fired, fresh and handled cover the last 24 h');
    const cells = screen.getAllByTestId('row-counts');
    expect(cells[0].textContent).toContain('fired 1 · fresh 0 · handled 0 in 24 h');
    expect(cells[1].textContent).toContain('fired 0 · fresh 0 · handled 0 in 24 h');
  });

  it('keeps the failed runs of a quiet row in its cell', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(quiet(2, { failed_24h: 3, sweeps_24h: 24 }));
    mount();
    await screen.findByText('Analytic 0');
    expect(screen.getAllByTestId('row-counts')[0].textContent).toBe('failed 3 of 24 sweeps');
  });
});
