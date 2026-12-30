// The rows of the Hunts list (visual dogfood of 1.6.2): the status chip, the
// hosts of a hunt, the observation of a lead hunt and the words of the window.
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

const row = (over: Partial<HuntRow> = {}): HuntRow => ({
  id: 'H1',
  objective: 'Does srv-app-02 show signs of an attack?',
  kind: 'chat',
  status: 'complete',
  findingCount: 1,
  affectedHosts: 0,
  confidence: 0.7,
  startedBy: 'analyst-1',
  when: '1m',
  ts: new Date(Date.now() - 60_000).toISOString(),
  ...over,
});

async function show(hunt: HuntRow, search = '') {
  vi.mocked(getHunts).mockResolvedValue([hunt]);
  render(
    <MemoryRouter initialEntries={[`/hunts?tab=hunts${search}`]}>
      <ShellProvider>
        <Hunts />
      </ShellProvider>
    </MemoryRouter>,
  );
  return screen.findByTestId('hunt-row');
}

describe('HHC-28: the status of a hunt that did not confirm a threat', () => {
  it.each(['not_confirmed', 'no_threat_confirmed'] as const)(
    'holds the outcome in the chip and the counts on a second line, for %s',
    async (outcome) => {
      const label = 'Did not confirm a threat · 1 false positive · 1 finding needs more info';
      const r = await show(row({ outcome, outcome_label: label }));
      const status = within(r).getByTestId('hunt-status');
      expect(within(status).getByTestId('hunt-status-outcome').textContent).toBe('Did not confirm a threat');
      expect(within(status).getByTestId('hunt-status-counts').textContent).toBe(
        '1 false positive · 1 finding needs more info',
      );
      expect(status.getAttribute('title')).toContain(label);
    },
  );

  it('shows no second line when the label holds no count', async () => {
    const r = await show(row({ outcome: 'not_confirmed', outcome_label: 'Did not confirm a threat' }));
    expect(within(r).getByTestId('hunt-status').textContent).toBe('Did not confirm a threat');
    expect(within(r).queryByTestId('hunt-status-counts')).toBeNull();
  });
});

describe('HHC-28: the hosts of a hunt whose findings are not counted', () => {
  it('leaves the cell empty', async () => {
    const r = await show(row({ status: 'error', outcome: 'could_not_run', steps: 5 }));
    expect(within(r).getByText('not counted')).toBeInTheDocument();
    expect(within(r).getByTestId('hunt-hosts-H1').textContent).toBe('');
  });
});

describe('HHC-10: the column Hosts counts the hosts that the hunt page lists', () => {
  it('shows the hosts named', async () => {
    const r = await show(row({ outcome: 'no_threat', affectedHosts: 0, hostsNamed: 1 }));
    expect(within(r).getByTestId('hunt-hosts-H1').textContent).toBe('1');
    expect(screen.getByTitle('The hosts that the hunt page lists under Hosts named.').textContent).toBe('Hosts');
  });

  it('shows the affected hosts when an older server sends no such count', async () => {
    const r = await show(row({ outcome: 'no_threat', affectedHosts: 2 }));
    expect(within(r).getByTestId('hunt-hosts-H1').textContent).toBe('2');
  });
});

describe('HHC-29: the observation of a lead hunt', () => {
  const objective = [
    '[lead 1] Investigate srv-file-01. The lead formed from a departure.',
    'Observations:',
    '- The connection rate on Friday 10:00 EST is 19 per hour. The baseline expects 2 per hour at that hour of the week. The departure lasted 3 hours.',
    '- ET SCAN Nmap: true positive at 0.92',
  ].join('\n');

  it('shows its first sentence, and the hover holds the whole objective', async () => {
    const r = await show(row({ objective, title: 'Lead 1 hunt: srv-file-01', starter: 'lead', leadId: 1 }));
    expect(within(r).getByTestId('hunt-row-reason').textContent).toBe(
      'One of the 2 observations that the hunt read: The connection rate on Friday 10:00 EST is 19 per hour.',
    );
    expect(within(r).getByTestId('hunt-row-objective').getAttribute('title')).toBe(objective);
  });

  it.each(['threat: Trojan:Win64/Example; action: Quarantine.', 'threat: HackTool:Win32/Example; action: Allow.'])(
    'names what the analytic quotes: %s',
    async (quoted) => {
      const hit = `Microsoft Defender detects a threat on a server: srv-a (1 document). ${quoted}`;
      const r = await show(
        row({
          objective: `[lead 2] Investigate srv-a. The lead formed from a catalog hit.\nObservations:\n- ${hit}`,
          title: 'Lead 2 hunt: srv-a',
          starter: 'lead',
          leadId: 2,
        }),
      );
      expect(within(r).getByTestId('hunt-row-reason').textContent).toBe(`Hunted on: ${hit}`);
    },
  );
});

describe('HHC-52: the words of the window', () => {
  it.each([
    ['1h', 'the last hour'],
    ['4h', 'the last 4 hours'],
  ])('reads %s as "%s"', async (range, words) => {
    await show(row(), `&range=${range}`);
    expect(screen.getByTestId('hunt-stats-line').textContent).toContain(`1 hunt in ${words}`);
  });
});
