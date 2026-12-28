// The Overlap chip of a hit card opens the drawer of the overlapping analytic
// and keeps the address of the hit list (review of the design refresh, R38).
//
// The hits block and the analytic table share the Analytics tab. The chip was
// a link to the fixed address `/hunts?tab=analytics&open=<id>`, so the press
// dropped the hit filter and the window: the list behind the drawer read All,
// and a reload opened on the default window.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getEvent: vi.fn(),
  getHuntCatalog: vi.fn().mockResolvedValue({ specs: [], sweeps_enabled: true }),
  markAnalyticShadowHitsRead: vi.fn(),
  markShadowHitRead: vi.fn().mockResolvedValue(undefined),
  setAnalyticStatus: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import { getAnalyticHits, type AnalyticHit } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticHits } from './AnalyticHits';
import { onRow } from '../test/rowNames';

const HOUR = 3_600_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const HIT: AnalyticHit = {
  id: 42,
  analytic_id: 'local-ntlm-failures',
  analytic_title: 'Remote NTLM logon failures target localuser account',
  analytic_status: 'shadow',
  recorded_in_shadow: true,
  tier: 'local',
  entity_kind: 'host',
  entity_key: '10.20.30.5',
  born_at: iso(3 * HOUR),
  first_seen_at: iso(3 * HOUR),
  occurrences: 4,
  summary: 'The 30 day dry run would have fired 8 times on 1 host.',
  state: 'hit',
  missing: [],
  receipts: {
    matched_ids: ['a1'],
    matched_fields: ['event.code'],
    dry_run: { window_days: 30, fires: 8, entities: ['10.20.30.5'] },
    overlap: [{ analytic: 'identity-dcsync', documents: 1 }],
    baseline: null,
    complete: true,
    missing: [],
  },
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 1,
} as AnalyticHit;

function LocationProbe() {
  const l = useLocation();
  return <div data-testid="loc">{l.pathname + l.search}</div>;
}

const mount = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts" element={<AnalyticHits />} />
        </Routes>
        <LocationProbe />
      </ShellProvider>
    </MemoryRouter>,
  );

const params = () => new URLSearchParams(screen.getByTestId('loc').textContent?.split('?')[1] ?? '');

describe('AnalyticHits: the Overlap chip', () => {
  it('keeps the hit filter and the window of the address', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [HIT], counts: { all: 3, unread: 1, live: 2, shadow: 1 } } as never);
    mount('/hunts?tab=analytics&hits=unread&range=30d');
    const card = await screen.findByTestId(`analytic-hit-${HIT.id}`);
    fireEvent.click(within(card).getByRole('button', { name: onRow('Show evidence') }));
    const chip = await within(card).findByRole('link', { name: /identity-dcsync/ });
    fireEvent.click(chip);
    const p = params();
    expect(p.get('open')).toBe('identity-dcsync');
    expect(p.get('tab')).toBe('analytics');
    expect(p.get('hits')).toBe('unread');
    expect(p.get('range')).toBe('30d');
    // The list behind the drawer keeps the Unread filter.
    const unread = screen.getAllByRole('button').find((b) => b.textContent?.startsWith('Unread'))!;
    expect(unread.getAttribute('aria-pressed')).toBe('true');
  });

  // NEGATIVE CONTROL: an address with no filter gets the tab and the analytic,
  // and the chip replaces the analytic of an open drawer.
  it('names the tab and replaces the open analytic', async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue({ hits: [HIT], counts: { all: 1, unread: 1, live: 0, shadow: 1 } } as never);
    mount('/hunts?open=other-analytic');
    const card = await screen.findByTestId(`analytic-hit-${HIT.id}`);
    fireEvent.click(within(card).getByRole('button', { name: onRow('Show evidence') }));
    const chip = await within(card).findByRole('link', { name: /identity-dcsync/ });
    const href = new URL(chip.getAttribute('href')!, 'http://soc.example.test');
    expect(href.pathname).toBe('/hunts');
    expect(Object.fromEntries(href.searchParams)).toEqual({ open: 'identity-dcsync', tab: 'analytics' });
  });
});
