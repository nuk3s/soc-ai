// Dogfood of 1.6.2, HHC-40, HHC-41 and SS-14. The captions of the ledger read
// from their end ("Leads, 0, this analytic fed"), a line of the hits cell
// started or ended with a separator, the ledger did not say that the time
// filter leaves it alone, and "blind 24" on a row named no unit.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalytics: vi.fn(),
  getAnalyticHits: vi.fn(),
  getHuntCatalog: vi.fn(),
  getLeadQuality: vi.fn().mockResolvedValue({ weeks: [], by_types: [], rule: '', note: '' }),
}));

import {
  getAnalytic,
  getAnalyticHits,
  getAnalytics,
  getHuntCatalog,
  type AnalyticDetail,
  type AnalyticRow,
  type HuntCatalog,
  type HuntCatalogSpec,
} from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticDrawer } from './AnalyticDrawer';
import { AnalyticsPanel } from './AnalyticsPanel';
import { HuntCatalogPanel } from './HuntCatalogPanel';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const ROW: AnalyticRow = {
  id: 'decoy-interaction',
  title: 'A machine opens a connection to a decoy',
  level: 'high',
  evaluator: 'match',
  scope_kind: 'decoy',
  tier: 'shipped',
  status: 'live',
  no_benign_baseline: false,
  observations_7d: 3,
  leads_7d: 1,
  hunted_7d: 0,
  dismissed_7d: 0,
  shadow_hits_7d: 0,
  unread_shadow_hits: 0,
  hit_counts: { new: 3, seen_again: 2, unread_any_age: 0 },
} as AnalyticRow;

const LEDGER: AnalyticDetail['ledger'] = {
  analytic_id: ROW.id,
  since: iso(30 * 24 * HOUR),
  observations: 0,
  entities: 0,
  shadow_hits: 0,
  unread_shadow_hits: 0,
  leads: 0,
  hunted: 0,
  promoted: 0,
  dismissed: {},
  docs_scanned: 3,
  runtime_ms: 1200,
  sweeps: 1,
  coverage: {},
};

const DETAIL: AnalyticDetail = {
  ...ROW,
  description: 'The analytic reads the events of the decoys.',
  spec_text: 'id: decoy-interaction\n',
  reason: null,
  ledger: LEDGER,
  versions: [],
  recent: [],
};

const SPEC: HuntCatalogSpec = {
  id: ROW.id,
  title: ROW.title,
  level: 'high',
  scope_kind: 'decoy',
  evaluator: 'match',
  coverage: null,
  attack: [],
  last_swept_at: iso(2 * 60_000),
  last_fired_at: null,
  blind: false,
  last_error: null,
  sweeps_24h: 24,
  fired_24h: 1,
  fresh_24h: 1,
  already_handled_24h: 0,
  shadow_24h: 0,
  undecided_docs: 0,
  unattributed_docs: 0,
  truncated_docs: 0,
};
const PROFILE: HuntCatalogSpec = {
  ...SPEC,
  id: 'profile-port',
  title: 'A host serves a new port',
  evaluator: 'profile',
  coverage: {
    last_run_at: iso(2 * 60_000),
    measured: 12,
    learning: 0,
    blind: 24,
    not_applicable: 0,
    fired: 0,
  } as HuntCatalogSpec['coverage'],
};
const CATALOG: HuntCatalog = {
  specs: [SPEC, PROFILE],
  sweeps_enabled: true,
  sweep_interval_minutes: 60,
  sweep_window_minutes: 1440,
  last_sweep_at: iso(2 * 60_000),
};

beforeEach(() => {
  vi.mocked(getAnalytic).mockReset().mockResolvedValue(DETAIL);
  vi.mocked(getAnalytics).mockReset().mockResolvedValue({ analytics: [ROW], counts: { live: 1, shadow: 0 } });
  vi.mocked(getAnalyticHits).mockReset().mockRejectedValue(new Error('not read'));
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue(CATALOG);
});

const wrap = (node: React.ReactNode, at = '/hunts?tab=analytics') =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <ShellProvider>{node}</ShellProvider>
    </MemoryRouter>,
  );
const drawer = (at?: string) => wrap(<AnalyticDrawer analyticId={ROW.id} onClose={() => {}} />, at);

describe('the captions of the outcome ledger', () => {
  it('reads each cell from its number on', async () => {
    drawer();
    expect((await screen.findByTestId('ledger-leads')).textContent).toBe('Leads0leads from this analytic');
    expect(screen.getByTestId('ledger-status-changes').textContent).toBe('Status changes0on record');
    expect(screen.getByTestId('ledger-dismissed').textContent).toBe('Dismissed0');
    expect(screen.queryByTestId('ledger-version')).toBeNull();
  });

  it('counts one lead in the singular, and keeps the reasons of a dismissal', async () => {
    vi.mocked(getAnalytic).mockResolvedValue({
      ...DETAIL,
      ledger: { ...LEDGER, leads: 1, dismissed: { expected_for_role: 2 } },
    });
    drawer();
    expect((await screen.findByTestId('ledger-leads')).textContent).toBe('Leads1lead from this analytic');
    expect(screen.getByTestId('ledger-dismissed').textContent).toBe('Dismissed2expected for role ×2');
  });

  it('says that the time filter does not change the ledger', async () => {
    drawer();
    const heading = await screen.findByText('Outcome ledger · last 30 days');
    expect(heading.parentElement!.textContent).toBe(
      'Outcome ledger · last 30 days. The time filter does not change it.',
    );
  });
});

describe('the hits cell of the Analytics table', () => {
  it('holds each count in a part that does not wrap, with its comma', async () => {
    wrap(<AnalyticsPanel />);
    const cell = await screen.findByTestId(`week-${ROW.id}`);
    expect(cell.textContent).toBe('3 new, 2 seen again, 1 lead, 0 hunted, 0 dismissed');
    const parts = [...cell.children];
    expect(parts.map((p) => p.textContent)).toEqual([
      '3 new,',
      '2 seen again,',
      '1 lead,',
      '0 hunted,',
      '0 dismissed',
    ]);
    for (const part of parts) expect(part.className).toContain('whitespace-nowrap');
  });
});

describe('the rows of Status', () => {
  it('names the unit of the blind count, and one word for the last sweep in both groups', async () => {
    wrap(<HuntCatalogPanel />, '/operate');
    const profile = (await screen.findByText(PROFILE.title)).closest('li')!;
    expect(within(profile).getByTestId('row-counts').textContent).toBe(
      'fired 0 · measured 12 · learning 0 · blind hosts 24',
    );
    expect(within(profile).getByText('last sweep 2m ago')).toBeTruthy();
    const query = screen.getByText(SPEC.title).closest('li')!;
    expect(within(query).getByText('last sweep 2m ago')).toBeTruthy();
  });
});
