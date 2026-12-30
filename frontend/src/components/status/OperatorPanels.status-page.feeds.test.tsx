// The row "Local feeds" reads the state that the server judged (dogfood 2,
// SS2-12). Status counted the blocklists as present, while Setup health and
// Data sources called them partial.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { DataSource } from '../../lib/api';

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 500, offset: 0,
  }),
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn(),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  getMe: vi.fn().mockResolvedValue({ username: 'root', role: 'admin', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' }),
}));

import { getDataSources } from '../../lib/api';
import { OperatorPanels } from './OperatorPanels';

type State = 'active' | 'stale' | 'partial' | 'missing';

const feed = (id: string, state: State): DataSource & { state: State } => ({
  id,
  name: id,
  category: 'Local feed',
  egress: 'none',
  enabled: true,
  present: state !== 'missing',
  last_refreshed: null,
  needs_key: false,
  key_configured: false,
  note: '',
  state,
});

async function row(blocklists: State, maxmind: State, cloud: State): Promise<HTMLElement> {
  vi.mocked(getDataSources).mockResolvedValue({
    sources: [feed('blocklists', blocklists), feed('maxmind', maxmind), feed('cloud_prefixes', cloud)],
  });
  render(
    <MemoryRouter>
      <OperatorPanels />
    </MemoryRouter>,
  );
  return (await screen.findByText('Local feeds')).nextElementSibling as HTMLElement;
}

describe('Enrichment posture, the state of a local feed', () => {
  it.each<[State, State, State, string]>([
    ['partial', 'missing', 'missing', '1 of 3 present. Missing: GeoIP, cloud prefixes. Partial: blocklists.'],
    ['stale', 'active', 'active', '3 of 3 present. Stale: blocklists.'],
    ['active', 'partial', 'stale', '3 of 3 present. Partial: GeoIP. Stale: cloud prefixes.'],
  ])('%s, %s, %s', async (a, b, c, words) => {
    const value = await row(a, b, c);
    expect(value.textContent).toBe(words);
    expect(value.className).toContain('text-warn');
  });

  it('counts a feed as missing when its files are present and soc-ai loaded none', async () => {
    vi.mocked(getDataSources).mockResolvedValue({ sources: [{ ...feed('blocklists', 'missing'), present: true }] });
    render(
      <MemoryRouter>
        <OperatorPanels />
      </MemoryRouter>,
    );
    const value = (await screen.findByText('Local feeds')).nextElementSibling;
    expect(value?.textContent).toBe('0 of 1 present. Missing: blocklists.');
  });

  // NEGATIVE CONTROL.
  it('is green when each feed is active', async () => {
    const value = await row('active', 'active', 'active');
    expect(value.textContent).toBe('3 of 3 present');
    expect(value.className).toContain('text-success');
  });
});
