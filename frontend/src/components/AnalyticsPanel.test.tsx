// The Analytics tab. The status word is the column that was missing: a
// retired analytic and a quiet live one render the same row of zeros without
// it. The actions differ by status for the same reason, so a candidate can
// only be put in shadow and a shadow analytic can only be approved or
// rejected.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytics: vi.fn(),
  getAnalytic: vi.fn(),
  getHuntCatalog: vi.fn(),
  setAnalyticStatus: vi.fn(),
  createAnalytic: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import {
  getAnalytic,
  getAnalytics,
  getHuntCatalog,
  type AnalyticDetail,
  type AnalyticRow,
} from '../lib/api';
import { BLIND_NO_DATA } from '../lib/analyticRuns';
import { DemoProvider } from '../lib/demo';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticsPanel } from './AnalyticsPanel';
import { anyRow, onRow } from '../test/rowNames';

const base = {
  level: 'high',
  evaluator: 'match',
  scope_kind: 'host',
  no_benign_baseline: false,
  observations_7d: 0,
  leads_7d: 0,
  hunted_7d: 0,
  dismissed_7d: 0,
  shadow_hits_7d: 0,
  unread_shadow_hits: 0,
};

const SHIPPED_LIVE: AnalyticRow = {
  ...base,
  id: 'identity-4662-dcsync-nonmachine',
  title: 'A non-machine account reads directory replication rights',
  tier: 'shipped',
  status: 'live',
  no_benign_baseline: true,
  observations_7d: 12,
  leads_7d: 1,
  hunted_7d: 1,
};

const LOCAL_SHADOW: AnalyticRow = {
  ...base,
  id: 'local-svc-ticket',
  title: 'A Kerberos ticket request names a service account from a workstation',
  tier: 'local',
  status: 'shadow',
  shadow_hits_7d: 3,
  unread_shadow_hits: 2,
};

const LOCAL_CANDIDATE: AnalyticRow = {
  ...base,
  id: 'local-rare-parent',
  title: 'A rare parent process starts a shell',
  tier: 'local',
  status: 'candidate',
};

const DETAIL: AnalyticDetail = {
  ...SHIPPED_LIVE,
  description: 'The analytic reads event 4662 and the replication rights it names.',
  spec_text: 'id: identity-4662-dcsync-nonmachine\n',
  reason: null,
  ledger: {
    analytic_id: SHIPPED_LIVE.id,
    since: new Date(Date.now() - 30 * 86_400_000).toISOString(),
    observations: 61,
    entities: 9,
    shadow_hits: 0,
    unread_shadow_hits: 0,
    leads: 4,
    hunted: 2,
    promoted: 1,
    dismissed: {},
    docs_scanned: 1200,
    runtime_ms: 900,
    sweeps: 30,
    coverage: {},
  },
  versions: [],
  recent: [],
};

/** The address bar, so a test can read what the drawer wrote there. */
function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search}</div>;
}

const mount = (at = '/hunts?tab=analytics') =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <ShellProvider>
        <AnalyticsPanel />
        <LocationProbe />
      </ShellProvider>
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.mocked(getAnalytics).mockReset().mockResolvedValue({
    analytics: [SHIPPED_LIVE, LOCAL_SHADOW, LOCAL_CANDIDATE],
    counts: { live: 1, shadow: 1, candidate: 1 },
  });
  vi.mocked(getAnalytic).mockReset().mockResolvedValue(DETAIL);
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue(RAN);
});

/** Both loops on, both ran ten minutes ago. */
const RAN = {
  specs: [],
  sweeps_enabled: true,
  sweep_interval_minutes: 60,
  sweep_window_minutes: 61,
  last_sweep_at: new Date(Date.now() - 600_000).toISOString(),
  prior_sweeps_enabled: true,
  last_prior_run_at: new Date(Date.now() - 600_000).toISOString(),
};

// F2. Production had sweeps_enabled false and last_sweep_at null. The tab
// showed sixteen green "live" dots, and the only sign was "last sweep never".
// Review 2026-12-06, hunt-x15: a failed read of the analytics showed one dim
// sentence with no Retry, while the hunt list showed the error state.
describe('AnalyticsPanel when the read fails', () => {
  it('shows the error state with a Retry that reads again', async () => {
    const answer = await vi.mocked(getAnalytics)();
    vi.mocked(getAnalytics).mockReset().mockRejectedValueOnce(new Error('HTTP 500')).mockResolvedValue(answer);
    mount();
    expect(await screen.findByText('Could not load the analytics')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.queryByText('Could not load the analytics')).toBeNull());
    expect(getAnalytics).toHaveBeenCalledTimes(2);
  });
});

describe('AnalyticsPanel when the sweeps do not run', () => {
  it('says sweeps are off and no analytic has run, with the setting', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      sweeps_enabled: false,
      last_sweep_at: null,
      last_prior_run_at: null,
    });
    mount();
    const notice = await screen.findByTestId('analytics-sweeps-notice');
    expect(notice.textContent).toContain('Sweeps are off. No analytic has run.');
    expect(within(notice).getByRole('link').getAttribute('href')).toBe(
      '/config#triage-automation',
    );
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(live).getByText('live, not running')).toBeTruthy();
    expect(within(live).queryByText('live')).toBeNull();
  });

  it('keeps a profile analytic live when only the profile sweep runs', async () => {
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [SHIPPED_LIVE, { ...SHIPPED_LIVE, id: 'prior-x', evaluator: 'profile' }],
      counts: { live: 2 },
    });
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      sweeps_enabled: false,
      last_sweep_at: null,
    });
    mount();
    const notice = await screen.findByTestId('analytics-sweeps-notice');
    expect(notice.textContent).toContain('Sweeps are off. No match analytic has run.');
    const match = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(match).getByText('live, not running')).toBeTruthy();
    const profile = screen.getByTestId('analytic-prior-x');
    expect(within(profile).getByText('live')).toBeTruthy();
  });

  it('runs a model analytic in the profile sweep, as a profile analytic', async () => {
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [
        SHIPPED_LIVE,
        { ...SHIPPED_LIVE, id: 'model-x', evaluator: 'model', status: 'shadow' },
      ],
      counts: { live: 1, shadow: 1 },
    });
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      sweeps_enabled: false,
      last_sweep_at: null,
    });
    mount();
    const match = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(match).getByText('live, not running')).toBeTruthy();
    const model = screen.getByTestId('analytic-model-x');
    expect(within(model).getByText('shadow')).toBeTruthy();
    expect(within(model).queryByText('shadow, not running')).toBeNull();
  });

  it('shows no notice when both sweeps run', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(screen.queryByTestId('analytics-sweeps-notice')).toBeNull();
  });

  it('says "1 lead", never "1 leads"', async () => {
    mount();
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(live.textContent).toContain('1 lead,');
    expect(live.textContent).not.toContain('1 leads');
  });

  it('says a coverage at the recent cap is capped', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      specs: [
        {
          id: SHIPPED_LIVE.id,
          coverage: {
            last_run_at: RAN.last_prior_run_at,
            measured: 11,
            learning: 0,
            blind: 489,
            not_applicable: 0,
            fired: 0,
            shadow: false,
            recent_cap: 500,
            capped: true,
          },
          blind: false,
        },
      ],
    } as never);
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).getByText('11 measured · 489 blind hosts · capped at 500')).toBeTruthy();
  });
});

describe('AnalyticsPanel', () => {
  it('states the counts and the legend', async () => {
    mount();
    await screen.findByText(/3 analytics · 1 live \(1 measuring, 0 blind\) · 1 shadow · 1 draft · 0 retired/);
    // Each status says what the sweep does and what happens to what it finds.
    // "runs, recorded, not raised" named neither actor.
    const legend = screen.getByTestId('analytics-legend');
    expect(legend.textContent).toContain('live: the sweep runs the analytic and raises what it finds.');
    expect(legend.textContent).toContain('shadow: the sweep runs the analytic and records what it finds.');
    expect(legend.textContent).toContain('draft: the sweep has never run the analytic.');
    expect(legend.textContent).toContain('retired: the analytic keeps its ledger and its reason.');
    // C6: the paused status was nowhere on the screen.
    expect(legend.textContent).toContain(
      'Paused by soc-ai: soc-ai moved a live analytic to shadow. The analytic fired too often ' +
        'or was often wrong. Approve it or reject it.',
    );
    // Lab round 2026-11-22, AN2: the two words of a run that read no
    // document, each with one meaning.
    expect(legend.textContent).toContain(
      `blind on the last sweep: ${BLIND_NO_DATA} The grid holds no event of the type that this analytic reads.`,
    );
    expect(legend.textContent).toContain(
      'last sweep failed: the grid refused the query, or it did not answer.',
    );
  });

  // Two analytics on one subject read the same from the title alone, and the
  // id is what an objective and a CLI call need.
  it('puts the analytic id under every title, in the mono face', async () => {
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    const id = within(row).getByText(SHIPPED_LIVE.id);
    expect(id.className).toContain('font-mono');
  });

  it('keeps the action buttons on one line and widens the column at lg', async () => {
    mount();
    const row = await screen.findByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(row).getByRole('button', { name: onRow('Approve') }).className).toContain(
      'whitespace-nowrap',
    );
    const actions = screen.getByText('Actions');
    expect(actions.className).toContain('lg:w-[210px]');
  });

  it('marks a candidate that is specific to one case, and no other row', async () => {
    const pin = 'The clause on host.name pins the analytic to one host. Describe the behaviour.';
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [SHIPPED_LIVE, LOCAL_SHADOW, { ...LOCAL_CANDIDATE, pinned: [pin] }],
      counts: { live: 1, shadow: 1, candidate: 1 },
    });
    mount();
    const marker = await screen.findByTestId(`analytic-specific-${LOCAL_CANDIDATE.id}`);
    expect(marker.textContent).toBe('specific');
    expect(marker.getAttribute('title')).toContain(pin);
    expect(screen.queryByTestId(`analytic-specific-${LOCAL_SHADOW.id}`)).toBeNull();
    expect(screen.queryByTestId(`analytic-specific-${SHIPPED_LIVE.id}`)).toBeNull();
  });

  // A shadow analytic that soc-ai moved back from live reads apart from one an
  // analyst put in shadow. The chip carries the reason.
  it('marks an analytic that soc-ai holds in shadow, and no other row', async () => {
    const reason = 'The analytic wrote 42 hits in 24 hours. Its fire budget is 10 a day.';
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [
        { ...SHIPPED_LIVE, status: 'shadow', held_by_system: reason },
        LOCAL_SHADOW,
        LOCAL_CANDIDATE,
      ],
      counts: { shadow: 2, candidate: 1 },
    });
    mount();
    const chip = await screen.findByTestId(`analytic-held-${SHIPPED_LIVE.id}`);
    expect(chip.textContent).toBe('Paused by soc-ai');
    expect(chip.getAttribute('title')).toContain('soc-ai moved this analytic from live to shadow.');
    expect(chip.getAttribute('title')).toContain(reason);
    expect(screen.queryByTestId(`analytic-held-${LOCAL_SHADOW.id}`)).toBeNull();
    expect(screen.queryByTestId(`analytic-held-${LOCAL_CANDIDATE.id}`)).toBeNull();
  });

  it('gives every row its status word, its source and its method', async () => {
    mount();
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(live).getByText('live')).toBeTruthy();
    // C6: the source and the method in words, not "shipped" and "match".
    expect(within(live).getByText(/shipped with soc-ai/)).toBeTruthy();
    expect(within(live).getByText(/method: /)).toBeTruthy();
    const shadow = screen.getByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(shadow).getByText('shadow')).toBeTruthy();
    expect(within(shadow).getByText(/written here/)).toBeTruthy();
    expect(within(shadow).getByText(/3 shadow hits · 2 unread at any age/)).toBeTruthy();
  });

  // WI2: the row prints the three numbers of every surface. The column
  // heading states the 7 days, and the unread line states its own window.
  it('states new, seen again and unread at any age from the server counts', async () => {
    const counts = { unit: 'hit', since: new Date().toISOString(), until: null };
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [
        { ...SHIPPED_LIVE, hit_counts: { ...counts, new: 12, seen_again: 30, unread_any_age: 0 } },
        { ...LOCAL_SHADOW, hit_counts: { ...counts, new: 15, seen_again: 82, unread_any_age: 56 } },
      ],
      counts: { live: 1, shadow: 1 },
    });
    mount();
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(live.textContent).toContain('12 new, 30 seen again, 1 lead,');
    const shadow = screen.getByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(shadow.textContent).toContain('15 new, 82 seen again,');
    expect(within(shadow).getByText('56 unread at any age')).toBeTruthy();
    // The old count with no window of its own is gone.
    expect(within(shadow).queryByText(/shadow hit/)).toBeNull();
    expect(screen.getByText('Last 7 days')).toBeTruthy();
  });

  it('offers the actions the status allows and no others', async () => {
    mount();
    const shadow = await screen.findByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(shadow).getByRole('button', { name: onRow('Approve') })).toBeTruthy();
    expect(within(shadow).getByRole('button', { name: onRow('Reject') })).toBeTruthy();
    expect(within(shadow).queryByRole('button', { name: anyRow('Run in shadow') })).toBeNull();

    const candidate = screen.getByTestId(`analytic-${LOCAL_CANDIDATE.id}`);
    expect(within(candidate).getByRole('button', { name: onRow('Run in shadow') })).toBeTruthy();
    expect(within(candidate).queryByRole('button', { name: anyRow('Approve') })).toBeNull();

    const live = screen.getByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(live).getByRole('button', { name: onRow('Hunt with this') })).toBeTruthy();
    expect(within(live).getByRole('button', { name: onRow('Retire') })).toBeTruthy();
  });

  // `t_run_analytic` runs a `match` analytic only. "Hunt with this" on a
  // profile or a model analytic started a hunt whose first step failed with
  // could_not_run. The range carries 11 live profile analytics and 2 model
  // analytics, so every one of them is covered here.
  it('offers a hunt on a live match analytic only', async () => {
    const profiles: AnalyticRow[] = Array.from({ length: 11 }, (_, i) => ({
      ...base,
      id: `profile-${i}`,
      title: `Profile analytic ${i}`,
      evaluator: 'profile',
      tier: 'shipped',
      status: 'live',
    }));
    const model: AnalyticRow = {
      ...base,
      id: 'model-logon-chain',
      title: 'A logon chain the network model has not seen',
      evaluator: 'model',
      tier: 'shipped',
      status: 'live',
    };
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [SHIPPED_LIVE, model, ...profiles],
      counts: { live: 13 },
    });
    mount();
    for (const row of [model, ...profiles]) {
      const tr = await screen.findByTestId(`analytic-${row.id}`);
      expect(within(tr).queryByRole('button', { name: anyRow('Hunt with this') })).toBeNull();
      expect(within(tr).getByTestId('analytic-no-hunt').textContent).toBe(
        'A hunt cannot run this analytic. The profile sweep runs it every hour.',
      );
      // The other live action stays.
      expect(within(tr).getByRole('button', { name: onRow('Retire') })).toBeTruthy();
    }
    // Negative control: the match analytic keeps the control and no line.
    const live = screen.getByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(live).getByRole('button', { name: onRow('Hunt with this') })).toBeTruthy();
    expect(within(live).queryByTestId('analytic-no-hunt')).toBeNull();
  });

  it('says nothing about a hunt on a profile analytic that is not live', async () => {
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [{ ...LOCAL_SHADOW, evaluator: 'profile' }],
      counts: { shadow: 1 },
    });
    mount();
    const tr = await screen.findByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(tr).queryByTestId('analytic-no-hunt')).toBeNull();
  });

  it('opens the drawer on the analytic title', async () => {
    mount();
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    fireEvent.click(within(live).getByRole('button', { name: SHIPPED_LIVE.title }));
    await waitFor(() => expect(getAnalytic).toHaveBeenCalledWith(SHIPPED_LIVE.id));
    expect(await screen.findByText('Outcome ledger · last 30 days')).toBeTruthy();
  });

  // The same drawer opened from a lead page link lives in the address and
  // survives a reload. Opened from a title it did not, so a reload closed it
  // and the address described a screen the analyst was not looking at.
  it('writes the analytic it opened into the address, and takes it out again', async () => {
    mount();
    const live = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    fireEvent.click(within(live).getByRole('button', { name: SHIPPED_LIVE.title }));
    await waitFor(() =>
      expect(screen.getByTestId('loc').textContent).toBe(
        `/hunts?tab=analytics&open=${SHIPPED_LIVE.id}`,
      ),
    );

    fireEvent.keyDown(window, { key: 'Escape' });
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toBe('/hunts?tab=analytics'));
  });

  it('opens the analytic the address names', async () => {
    mount(`/hunts?tab=analytics&open=${SHIPPED_LIVE.id}`);
    await waitFor(() => expect(getAnalytic).toHaveBeenCalledWith(SHIPPED_LIVE.id));
    expect(await screen.findByRole('dialog')).toBeTruthy();
  });
});


// The coverage column spoke for a sweep it never named, and a row that is
// blind on that sweep read as an analytic that found nothing.
describe('AnalyticsPanel sweep', () => {
  const SWEPT = {
    specs: [
      {
        id: SHIPPED_LIVE.id,
        title: SHIPPED_LIVE.title,
        level: 'high',
        coverage: {
          last_run_at: new Date(Date.now() - 3_600_000).toISOString(),
          measured: 6,
          learning: 0,
          blind: 38,
          not_applicable: 0,
          fired: 0,
          shadow: false,
        },
        last_swept_at: new Date(Date.now() - 600_000).toISOString(),
        last_fired_at: null,
        blind: true,
        last_error: null,
        sweeps_24h: 24,
        fired_24h: 0,
      },
    ],
    sweeps_enabled: true,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 61,
    last_sweep_at: new Date(Date.now() - 600_000).toISOString(),
  };

  it('names the sweep the coverage column speaks for', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(SWEPT as never);
    mount();
    const line = await screen.findByTestId('analytics-sweep');
    expect(line.textContent).toBe('last sweep 10m ago · looks back 61 min');
  });

  it('says never when no sweep has run', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({ ...RAN, last_sweep_at: null });
    mount();
    const line = await screen.findByTestId('analytics-sweep');
    expect(line.textContent).toBe('last sweep never · looks back 61 min');
  });

  it('marks a row the newest sweep could not see', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(SWEPT as never);
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    // One cell states it: the status cell when it says "blind on the last
    // run", the coverage cell otherwise (review 2026-12-06, hunt-14).
    expect(row.textContent?.match(/blind on the last (run|sweep)/g) ?? []).toHaveLength(1);
    const quiet = screen.getByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(quiet).queryByText('blind on the last sweep')).toBeNull();
  });

  // The coverage counts implied "now". On the range they were scored
  // against baselines three days old, and on production against a table
  // where two dimensions could not be measured at all.
  const withBaseline = (extra: Record<string, unknown>) => ({
    ...SWEPT,
    specs: [{ ...SWEPT.specs[0], coverage: { ...SWEPT.specs[0].coverage, ...extra } }],
  });

  it('says how old the baseline the coverage was scored against is', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      withBaseline({
        profiles_built_at: new Date(Date.now() - 26 * 3_600_000).toISOString(),
        profiles_stale: true,
        profiles_reason: null,
      }) as never,
    );
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).getByText('6 measured · 38 blind hosts · profiles built 26 h ago, stale')).toBeTruthy();
  });

  // N2 of the 2026-10-05 verification. The sweep now opens every reason with
  // its count, so the reason reads as one sentence and needs no label.
  it('says why the blind entities are blind when the sweep named a reason', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      withBaseline({
        blind: 56,
        blind_reason:
          '35 of 56 blind hosts: the role of this host is not known well enough. ' +
          'The confidence is 0.50 and the gate is 0.90.',
      }) as never,
    );
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).getByTestId(`analytic-blind-reason-${SHIPPED_LIVE.id}`).textContent).toBe(
      '35 of 56 blind hosts: the role of this host is not known well enough. ' +
        'The confidence is 0.50 and the gate is 0.90.',
    );
  });

  it('keeps the label on a reason an older sweep stored with no count', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      withBaseline({
        blind: 103,
        blind_reason: 'the baseline holds no hourly series yet. The next profile build writes one.',
      }) as never,
    );
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).getByTestId(`analytic-blind-reason-${SHIPPED_LIVE.id}`).textContent).toBe(
      'blind: the baseline holds no hourly series yet. The next profile build writes one.',
    );
  });

  it('shows no blind reason when the sweep named none or nothing is blind', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      withBaseline({ blind: 0, blind_reason: 'stale text from an older sweep' }) as never,
    );
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).queryByTestId(`analytic-blind-reason-${SHIPPED_LIVE.id}`)).toBeNull();
  });

  it('says why the baseline could not be measured', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(
      withBaseline({
        profiles_built_at: new Date(Date.now() - 3_600_000).toISOString(),
        profiles_stale: false,
        profiles_reason: 'active_hours: Trying to create too many buckets',
      }) as never,
    );
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(
      within(row).getByText(
        '6 measured · 38 blind hosts · baseline unmeasurable: active_hours: Trying to create too many buckets',
      ),
    ).toBeTruthy();
  });

  // A learned detector reads no stored host profile. The cell read
  // "baseline 13 h old", the build time of the profiles it never reads.
  it('gives a model analytic no baseline age and keeps it on a profile analytic', async () => {
    const built = new Date(Date.now() - 13 * 3_600_000).toISOString();
    const coverage = { ...SWEPT.specs[0].coverage, profiles_built_at: built, profiles_stale: false, profiles_reason: null };
    const model: AnalyticRow = {
      ...base,
      id: 'model-logon-chain',
      title: 'A logon chain the network model has not seen',
      evaluator: 'model',
      tier: 'shipped',
      status: 'shadow',
    };
    const profile: AnalyticRow = {
      ...base,
      id: 'profile-connection-rate-collapsed',
      title: 'The connection rate of a host collapsed',
      evaluator: 'profile',
      tier: 'shipped',
      status: 'live',
    };
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [model, profile],
      counts: { live: 1, shadow: 1 },
    });
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...SWEPT,
      specs: [
        { ...SWEPT.specs[0], id: model.id, evaluator: 'model', coverage },
        { ...SWEPT.specs[0], id: profile.id, evaluator: 'profile', coverage },
      ],
    } as never);
    mount();
    const modelRow = await screen.findByTestId(`analytic-${model.id}`);
    await waitFor(() => expect(within(modelRow).getByText('6 measured · 38 blind hosts')).toBeTruthy());
    expect(modelRow.textContent).not.toContain('profiles built 13 h ago');
    // Negative control: the profile analytic reads the same coverage with its age.
    const profileRow = screen.getByTestId(`analytic-${profile.id}`);
    expect(within(profileRow).getByText('6 measured · 38 blind hosts · profiles built 13 h ago')).toBeTruthy();
  });

  it('reads an older backend without baseline fields unchanged', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(SWEPT as never);
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(within(row).getByText('6 measured · 38 blind hosts')).toBeTruthy();
  });

  it('names a rejection in the legend', async () => {
    mount();
    const legend = await screen.findByTestId('analytics-legend');
    expect(legend.textContent).toContain(
      'Rejected: the analytic is retired, and the reason is on record.',
    );
    // R3 STE 5: the legend names the controls and says no "You decide".
    expect(legend.textContent).toContain('Approve it or reject it.');
    expect(legend.textContent).not.toContain('You decide');
  });
});

// hunt-w11: the titles were bold accent blue, so the table had a heavy blue
// column, and the dot before "no benign baseline" wrapped alone.
describe('AnalyticsPanel row headline', () => {
  it('sets the title in the text color, and the dot inside the tag it leads', async () => {
    mount();
    const title = await screen.findByTestId(`title-of-analytic-${SHIPPED_LIVE.id}`);
    expect(title.className).toContain('text-text');
    expect(title.className.split(' ')).not.toContain('text-accent');
    expect(title.className).not.toContain('font-semibold');
    const tag = screen.getByTestId(`no-baseline-${SHIPPED_LIVE.id}`);
    expect(tag.textContent).toBe('·no benign baseline');
    expect(tag.className).toContain('whitespace-nowrap');
  });

  it('NEGATIVE CONTROL: an analytic with a benign baseline has no tag and no dot', async () => {
    mount();
    await screen.findByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(screen.queryByTestId(`no-baseline-${LOCAL_SHADOW.id}`)).toBeNull();
  });
});

// The owner asked for the list to filter on criteria. Each filter lives in
// the address bar, so a link carries it and a reload keeps it.
describe('AnalyticsPanel filters', () => {
  const rowIds = () =>
    screen
      .getAllByTestId(/^analytic-(?!blind-)/)
      .map((el) => el.getAttribute('data-testid')?.replace('analytic-', ''));

  it('filters on the status chip and states the match count', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    fireEvent.click(screen.getByRole('button', { name: /^Shadow/ }));
    await waitFor(() => expect(rowIds()).toEqual([LOCAL_SHADOW.id]));
    expect(screen.getByTestId('analytics-counts').textContent).toContain(
      '1 of 3 analytics match',
    );
  });

  // hunt-f15: the labels read "Source: any" beside "level: any", and Retire
  // moved left on a row with no Hunt with this.
  it('writes each filter label with one capital and keeps Retire at the right edge', async () => {
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    expect(screen.getByRole('option', { name: 'Level: any' })).toBeTruthy();
    expect(screen.getByRole('option', { name: 'Level: critical' })).toBeTruthy();
    expect(screen.queryByRole('option', { name: /^level:/ })).toBeNull();
    const retire = within(row).getByRole('button', { name: onRow('Retire') });
    expect(retire.closest('td')?.firstElementChild?.className).toContain('justify-end');
  });

  it('reads the filter from the address', async () => {
    mount('/hunts?tab=analytics&status=candidate');
    await screen.findByTestId(`analytic-${LOCAL_CANDIDATE.id}`);
    expect(rowIds()).toEqual([LOCAL_CANDIDATE.id]);
  });

  it('searches the title and the id', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    const box = screen.getByPlaceholderText('Search title or id');
    fireEvent.change(box, { target: { value: 'rare-parent' } });
    await waitFor(() => expect(rowIds()).toEqual([LOCAL_CANDIDATE.id]));
    fireEvent.change(box, { target: { value: 'kerberos' } });
    await waitFor(() => expect(rowIds()).toEqual([LOCAL_SHADOW.id]));
  });

  it('filters on the source and offers only the sources the list carries', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    // C6: "tier" needed the manual. The address keeps the stored name.
    const tier = screen.getByRole('combobox', { name: 'Source' });
    expect([...tier.querySelectorAll('option')].map((o) => o.textContent)).toEqual([
      'Source: any',
      'Source: written here',
      'Source: shipped with soc-ai',
    ]);
    fireEvent.change(tier, { target: { value: 'local' } });
    await waitFor(() => expect(rowIds()).toEqual([LOCAL_SHADOW.id, LOCAL_CANDIDATE.id]));
  });

  it('says when nothing matches and clears the filters from there', async () => {
    mount('/hunts?tab=analytics&status=retired&tier=local');
    expect(await screen.findByText('No analytic matches these filters.')).toBeTruthy();
    // One in the toolbar, one in the empty state. Either clears.
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[1]);
    await waitFor(() => expect(rowIds()).toHaveLength(3));
    expect(screen.getByTestId('analytics-counts').textContent).toContain('3 analytics');
    expect(screen.queryByRole('button', { name: 'Clear filters' })).toBeNull();
  });

  it('keeps only the analytics active in the last 7 days', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    fireEvent.click(screen.getByRole('checkbox', { name: /active in the last 7 days/ }));
    await waitFor(() => expect(rowIds()).toEqual([SHIPPED_LIVE.id]));
  });

  // Review 2026-12-07, shell-y4: a 32px search stood beside four 36px selects
  // and a native white check box of 13px.
  it('gives the filter row one height and the check box of the tables', async () => {
    mount();
    await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    for (const name of ['Source', 'Level', 'Method', 'Applies to']) {
      const select = screen.getByRole('combobox', { name });
      expect(select.parentElement?.className).toMatch(/\bh-8\b/);
      expect(select.className).not.toMatch(/\bpy-2\b/);
    }
    const box = screen.getByRole('checkbox', { name: /active in the last 7 days/ });
    expect(box.tagName).toBe('BUTTON');
    // NEGATIVE CONTROL: no native check box is left in the row.
    expect(document.querySelector('input[type="checkbox"]')).toBeNull();
  });
});


// Dogfood 2026-10-19 R3-D1. Nine live query analytics read a green "live",
// "0 observations" and "last sweep 13m ago" while every sweep failed. The
// catalog held the error and the tab never read it.
describe('AnalyticsPanel, a failed sweep', () => {
  const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
  const failedSpec = {
    id: SHIPPED_LIVE.id,
    title: SHIPPED_LIVE.title,
    level: 'high',
    scope_kind: 'host',
    attack: [],
    evaluator: 'match',
    coverage: null,
    last_swept_at: ago(13 * 60_000),
    last_fired_at: null,
    blind: false,
    last_error: 'precondition: ConnectionError(Cannot connect to host 192.0.2.10:9200)',
    last_error_text: 'soc-ai could not connect to the grid.',
    sweeps_24h: 25,
    fired_24h: 0,
    fresh_24h: 0,
    already_handled_24h: 0,
    shadow_24h: 0,
    undecided_docs: 0,
    unattributed_docs: 0,
    truncated_docs: 0,
    failed_24h: 25,
    failing_since: ago(4 * 86_400_000),
  };
  const FAILED = {
    ...RAN,
    last_sweep_at: ago(13 * 60_000),
    specs: [failedSpec],
    sweep_health: {
      last_run_at: ago(13 * 60_000),
      last_outcome: 'failed',
      last_error_text: 'soc-ai could not connect to the grid.',
      runs_24h: 25,
      failed_24h: 25,
      failing_since: ago(4 * 86_400_000),
      counted_since: null,
    },
  };

  it('reads the row as failed, with the reason in words', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(FAILED);
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    await waitFor(() => expect(within(row).getByText('live, last sweep failed')).toBeTruthy());
    const dot = within(row).getByTestId('status-dot');
    expect(dot.getAttribute('data-run')).toBe('failed');
    const why = within(row).getByTestId(`analytic-failed-${SHIPPED_LIVE.id}`);
    expect(why.textContent).toBe('The last sweep failed 13m ago. soc-ai could not connect to the grid.');
    expect(row.textContent).not.toContain('ConnectionError');
  });

  it('states the loop result over the table', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue(FAILED);
    mount();
    const line = await screen.findByTestId('analytics-sweep-result-match');
    expect(line.textContent).toBe(
      'Analytic sweep: Last sweep failed 13m ago. soc-ai could not connect to the grid. ' +
        '25 of 25 sweeps failed in 24 h. First failure 4d ago.',
    );
    expect(screen.getByTestId('analytics-sweep').textContent).toContain('last sweep failed 13m ago');
  });

  it('shows no result line for a healthy loop', async () => {
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      sweep_health: {
        last_run_at: ago(10 * 60_000),
        last_outcome: 'ok',
        runs_24h: 24,
        failed_24h: 0,
      },
    });
    mount();
    await screen.findByTestId('analytics-sweep');
    expect(screen.queryByTestId('analytics-sweep-results')).toBeNull();
  });

  it('reads a profile analytic that measured no host as such', async () => {
    const PROFILE: AnalyticRow = {
      ...base,
      id: 'prior-hypervisor-novel-served-port',
      title: 'A hypervisor serves a new port',
      evaluator: 'profile',
      tier: 'shipped',
      status: 'live',
    };
    vi.mocked(getAnalytics).mockResolvedValue({ analytics: [PROFILE], counts: { live: 1 } });
    vi.mocked(getHuntCatalog).mockResolvedValue({
      ...RAN,
      specs: [
        {
          ...failedSpec,
          id: PROFILE.id,
          evaluator: 'profile',
          last_error: null,
          last_error_text: null,
          coverage: {
            last_run_at: ago(5 * 60_000),
            measured: 0,
            learning: 0,
            blind: 0,
            not_applicable: 0,
            fired: 0,
            shadow: false,
          },
        },
      ],
    });
    mount();
    const row = await screen.findByTestId(`analytic-${PROFILE.id}`);
    await waitFor(() => expect(within(row).getByText('live, measured no host')).toBeTruthy());
  });
});

// Dogfood 2026-10-19 R3 STE 6. "1 shadow hits · 1 unread".
describe('AnalyticsPanel, the shadow hit count', () => {
  it('says one shadow hit in the singular', async () => {
    vi.mocked(getAnalytics).mockResolvedValue({
      analytics: [{ ...LOCAL_SHADOW, shadow_hits_7d: 1, unread_shadow_hits: 1 }],
      counts: { shadow: 1 },
    });
    mount();
    const row = await screen.findByTestId(`analytic-${LOCAL_SHADOW.id}`);
    expect(within(row).getByText(/1 shadow hit · 1 unread/)).toBeTruthy();
    expect(row.textContent).not.toContain('1 shadow hits');
  });
});

// Dogfood 2026-10-19 R3-D14. Escape did not close the New analytic box.
describe('AnalyticsPanel, the New analytic box', () => {
  it('closes on Escape', async () => {
    mount();
    fireEvent.click(await screen.findByText('New analytic'));
    const box = await screen.findByTestId('new-analytic-box');
    fireEvent.keyDown(within(box).getByRole('textbox'), { key: 'Escape' });
    await waitFor(() => expect(screen.queryByTestId('new-analytic-box')).toBeNull());
    expect(screen.getByText('New analytic')).toBeTruthy();
  });

  // V1-H9: the box opened as a 200 px textarea in the right slot of the
  // panel header.
  it('opens as a full-width row under the header', async () => {
    mount();
    const open = await screen.findByRole('button', { name: 'New analytic' });
    const slot = open.parentElement as HTMLElement;
    fireEvent.click(open);
    const box = await screen.findByTestId('new-analytic-box');
    expect(slot.contains(box)).toBe(false);
    expect(box.className).toContain('w-full');
    const area = within(box).getByRole('textbox') as HTMLTextAreaElement;
    expect(Number(area.getAttribute('rows'))).toBeGreaterThanOrEqual(14);
    expect(area.className).toContain('w-full');
    expect(document.activeElement).toBe(area);
    // The button says the box is open, and a second press closes it.
    expect(open.getAttribute('aria-expanded')).toBe('true');
    fireEvent.click(open);
    await waitFor(() => expect(screen.queryByTestId('new-analytic-box')).toBeNull());
  });
});

// Review 2026-12-05, hunt-14: the Analytics tab opened on three explainers,
// and each row held a stack of zero counts.
describe('AnalyticsPanel first screen', () => {
  it('puts the definition and the status words after the table, in a closed fold', async () => {
    mount();
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    const legend = screen.getByTestId('analytics-legend');
    expect(row.compareDocumentPosition(legend) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(row.compareDocumentPosition(screen.getByTestId('define-analytic')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect((legend.closest('details') as HTMLDetailsElement).open).toBe(false);
  });
});

// At 390 px the refusal stood in the Actions column, about 2 words on each line
// (final check of the demo, m3).
describe('a refusal of the demo in the table', () => {
  afterEach(() => setDemoCopy(NO_COPY));
  it('stands in a row of its own over the whole table', async () => {
    setDemoCopy({ mode: 'open', copy: 'none', endsAt: null });
    render(
      <MemoryRouter initialEntries={['/hunts?tab=analytics']}>
        <DemoProvider demo>
          <ShellProvider>
            <AnalyticsPanel />
          </ShellProvider>
        </DemoProvider>
      </MemoryRouter>,
    );
    const row = await screen.findByTestId(`analytic-${SHIPPED_LIVE.id}`);
    fireEvent.click(within(row).getByRole('button', { name: onRow('Hunt with this') }));
    const refusal = await screen.findByTestId('demo-refusal');
    expect(row).not.toContainElement(refusal);
    expect(row.nextElementSibling).toContainElement(refusal);
    const columns = (row as HTMLTableRowElement).cells.length;
    expect(refusal.closest('td')).toHaveAttribute('colspan', String(columns));
  });
});
