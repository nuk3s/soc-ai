// The row "Local feeds" names each missing feed (dogfood of 1.6.2, SS-24).
// "1/3 present" did not say which feed to copy.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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

const feed = (id: string, name: string, present: boolean): DataSource => ({
  id,
  name,
  category: 'Local feed',
  egress: 'none',
  enabled: true,
  present,
  last_refreshed: null,
  needs_key: false,
  key_configured: false,
  note: '',
});

const feeds = (blocklists: boolean, maxmind: boolean, cloud: boolean) => [
  feed('blocklists', 'Blocklists (URLhaus, Feodo, Tor)', blocklists),
  feed('maxmind', 'MaxMind GeoLite2 (GeoIP / ASN)', maxmind),
  feed('cloud_prefixes', 'Cloud prefixes (AWS / GCP / Azure / Cloudflare)', cloud),
];

async function row(sources: DataSource[]): Promise<HTMLElement> {
  vi.mocked(getDataSources).mockResolvedValue({ sources });
  render(
    <MemoryRouter>
      <OperatorPanels />
    </MemoryRouter>,
  );
  return (await screen.findByText('Local feeds')).nextElementSibling as HTMLElement;
}

beforeEach(() => {
  vi.mocked(getDataSources).mockReset();
});

describe('Enrichment posture, local feeds', () => {
  it('names the two missing feeds, in amber', async () => {
    const value = await row(feeds(true, false, false));
    expect(value.textContent).toBe('1 of 3 present. Missing: GeoIP, cloud prefixes.');
    expect(value.className).toContain('text-warn');
  });

  it('names each feed when none is present', async () => {
    const value = await row(feeds(false, false, false));
    expect(value.textContent).toBe('0 of 3 present. Missing: blocklists, GeoIP, cloud prefixes.');
  });

  it('names nothing when each feed is present, in green', async () => {
    const value = await row(feeds(true, true, true));
    expect(value.textContent).toBe('3 of 3 present');
    expect(value.className).toContain('text-success');
  });

  it('uses the name of the server for a feed that it does not know', async () => {
    const value = await row([...feeds(true, true, true), feed('asn_owner', 'Network owners', false)]);
    expect(value.textContent).toBe('3 of 4 present. Missing: Network owners.');
  });
});
