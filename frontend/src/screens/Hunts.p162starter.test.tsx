// The column "Started by" and the hover of the status chip on the Hunts list
// (visual dogfood of 1.6.2, HHC-17 and HHC-01).
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { HuntRow } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: vi.fn(),
  getHuntStats: vi.fn().mockResolvedValue([]),
  getHuntTemplates: vi.fn().mockResolvedValue([]),
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  listSavedViews: vi.fn().mockResolvedValue([]),
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  getAnalyticHits: vi.fn().mockResolvedValue({ hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } }),
  getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
}));

import { getHunts } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

async function show(over: Partial<HuntRow>) {
  vi.mocked(getHunts).mockResolvedValue([
    {
      id: 'H1',
      objective: 'Does srv-app-02 show signs of an attack?',
      kind: 'chat',
      status: 'complete',
      findingCount: 1,
      affectedHosts: 0,
      confidence: 0.7,
      startedBy: 'avery',
      when: '1m',
      ts: new Date(Date.now() - 60_000).toISOString(),
      ...over,
    },
  ]);
  render(
    <MemoryRouter initialEntries={['/hunts?tab=hunts']}>
      <ShellProvider>
        <Hunts />
      </ShellProvider>
    </MemoryRouter>,
  );
  return screen.findByTestId('hunt-row');
}

describe('HHC-17: who started a hunt', () => {
  it.each<[string, Partial<HuntRow>, string]>([
    ['a lead', { starter: 'lead', kind: 'lead', leadId: 1, startedBy: 'auto-hunt' }, 'soc-ai, from lead 1'],
    ['a schedule', { starter: 'schedule', kind: 'scheduled', startedBy: 'scheduler' }, 'soc-ai, on schedule'],
    ['the catalog', { starter: 'catalog', kind: 'triggered', startedBy: 'hunt-catalog' }, 'soc-ai, from the catalog'],
    ['a campaign', { starter: 'campaign', startedBy: 'campaign-hunt' }, 'soc-ai, for a campaign'],
    ['a catalog row with no starter', { startedBy: 'hunt-catalog' }, 'soc-ai'],
    // The press of an analyst on a lead stores the starter "lead" with the
    // name of the analyst, so the cell names the analyst.
    ['an analyst on a lead', { starter: 'lead', kind: 'lead', leadId: 1, startedBy: 'avery' }, 'avery, from lead 1'],
    ['an analyst', { starter: 'analyst', startedBy: 'avery' }, 'avery'],
  ])('names %s', async (_what, over, words) => {
    const row = await show(over);
    expect(within(row).getByTestId('hunt-starter').textContent).toBe(words);
  });

  it('keeps the link on the lead', async () => {
    const row = await show({ starter: 'lead', leadId: 1, startedBy: 'auto-hunt' });
    expect(within(row).getByRole('link', { name: 'lead 1' })).toHaveAttribute('href', '/leads/1');
  });
});

describe('HHC-01: a hunt with no confirmed threat and the answer "Malicious" (D-39)', () => {
  it.each(['No threat confirmed', 'No threat confirmed · 1 false positive'])(
    'shows the chip of the verdicts for "%s", and the hover states the hunt answer',
    async (label) => {
      const row = await show({ outcome: 'no_threat_confirmed', outcome_label: label, assessment: 'malicious' });
      const status = within(row).getByTestId('hunt-status');
      expect(status.textContent).toMatch(/^No threat confirmed/);
      expect(status.textContent).not.toContain('Malicious');
      expect(status.getAttribute('title')).toContain('Hunt answer: Malicious.');
    },
  );

  it('NEGATIVE CONTROL: an answer that agrees adds nothing to the hover', async () => {
    const row = await show({
      outcome: 'no_threat_confirmed',
      outcome_label: 'No threat confirmed',
      assessment: 'no_malicious_indication',
    });
    expect(within(row).getByTestId('hunt-status').getAttribute('title')).not.toContain('Hunt answer');
  });
});
