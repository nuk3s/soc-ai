// The Settings link of the two analytics panels, by role (dogfood of 1.6.2,
// SS-01). Only an admin can open Settings. The analytic sweep is off by
// default, so an analyst on a default installation got a link to a refusal on
// Status and on Hunts.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMe: vi.fn(),
  getHuntCatalog: vi.fn(),
  getAnalytics: vi.fn(),
}));

import { getAnalytics, getHuntCatalog, getMe } from '../lib/api';
import { SessionProvider } from '../shell/Session';
import { AnalyticsPanel } from './AnalyticsPanel';
import { HuntCatalogPanel } from './HuntCatalogPanel';

const settingsLinks = () =>
  screen.queryAllByRole('link').filter((a) => a.getAttribute('href')?.startsWith('/config'));

beforeEach(() => {
  vi.mocked(getHuntCatalog).mockReset().mockResolvedValue({
    specs: [],
    sweeps_enabled: false,
    sweep_interval_minutes: 60,
    sweep_window_minutes: 1440,
    last_sweep_at: null,
  });
  vi.mocked(getAnalytics).mockReset().mockResolvedValue({ analytics: [], counts: {} });
});

async function mount(role: string | null, panel: JSX.Element) {
  vi.mocked(getMe).mockReset();
  if (role === null) vi.mocked(getMe).mockRejectedValue(new Error('502'));
  else vi.mocked(getMe).mockResolvedValue({ username: 'ana', role, status: '' } as Awaited<ReturnType<typeof getMe>>);
  render(
    <MemoryRouter>
      <SessionProvider>{panel}</SessionProvider>
    </MemoryRouter>,
  );
}

describe.each([
  ['Status', <HuntCatalogPanel key="s" />],
  ['Hunts', <AnalyticsPanel key="h" />],
])('the analytics panel of %s, with the analytic sweep off', (_page, panel) => {
  it.each(['analyst', 'token'])('names the admin and gives the role %s no link to Settings', async (role) => {
    await mount(role, panel);
    expect(await screen.findByText(/an admin can turn on Analytic sweeps in Settings\./i)).toBeTruthy();
    expect(settingsLinks()).toEqual([]);
  });

  it.each(['admin', null])('keeps the link for the role %s', async (role) => {
    await mount(role, panel);
    expect(await screen.findByRole('link', { name: /Triage automation/ })).toBeTruthy();
    expect(settingsLinks()).toHaveLength(1);
  });
});
