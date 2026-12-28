// Skeptic round 4: Hunt again on a row of the Hunts list started a console
// hunt of the objective for a lead hunt. The new hunt had no link to the
// lead, so the lead kept its old outcome and stayed in Needs you. The row
// now starts the hunt of the lead, as the hunt page does. The server refuses
// a closed lead, and the row then starts the console hunt of the objective.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DemoProvider } from '../lib/demo';
import type { HuntRow, HuntStat } from '../lib/types';

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));
vi.mock('react-router-dom', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

const getHuntsMock = vi.hoisted(() => vi.fn());
const getHuntStatsMock = vi.hoisted(() => vi.fn());
const getHuntTemplatesMock = vi.hoisted(() => vi.fn());
const getThreatsMock = vi.hoisted(() =>
  vi.fn().mockResolvedValue({ window: { since: '', until: '' }, rows: [], authorized: [], total: 0 }),
);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunts: getHuntsMock,
  getHuntStats: getHuntStatsMock,
  getHuntTemplates: getHuntTemplatesMock,
  getHuntSchedules: vi.fn().mockResolvedValue({ schedules: [], masterSwitchEnabled: true }),
  // Quiet state for the two surfaces merge 4 added. With no shadow hits the
  // band renders nothing, so the band count above the toolbar stays 2.
  getShadowHits: vi.fn().mockResolvedValue({ hits: [], unread: 0 }),
  getAnalytics: vi.fn().mockResolvedValue({ analytics: [], counts: {} }),
  // The three surfaces above the list, in their quiet state.
  getAnalyticHits: vi.fn().mockResolvedValue({
    hits: [],
    counts: { all: 0, unread: 0, live: 0, shadow: 0 },
  }),
  getNeedsYou: vi
    .fn()
    .mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
  getLeads: vi.fn().mockResolvedValue([]),
  getThreats: getThreatsMock,
  huntLead: vi.fn(),
  startHuntConsole: vi.fn(),
}));

import { ApiError, huntLead, startHuntConsole } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';
import { Hunts } from './Hunts';

const ROW: HuntRow = {
  id: 'H1',
  objective: '[lead 6] Investigate domainadmin, 10.1.10.11.',
  kind: 'lead',
  leadId: 6,
  status: 'complete',
  findingCount: 4,
  affectedHosts: 3,
  confidence: 0.7,
  startedBy: 'analyst',
  when: '8m',
  ts: '2026-08-12T10:00:00+00:00',
  chatCount: 0,
};

const STATS: HuntStat[] = [
  { label: 'Hunts', value: '7', sub: 'recent', tone: 'accent' },
  { label: 'Findings', value: '10', sub: 'surfaced', tone: 'warn' },
  { label: 'In progress', value: '1', sub: 'running now', tone: 'sigma' },
];

function renderHunts(row: HuntRow = ROW, path = '/hunts?tab=hunts') {
  getHuntsMock.mockResolvedValue([row]);
  getHuntStatsMock.mockResolvedValue(STATS);
  getHuntTemplatesMock.mockResolvedValue([]);
  return render(
    <MemoryRouter initialEntries={[path]}>
      <DemoProvider demo={false}>
        <ShellProvider>
          <Routes>
            <Route path="/hunts" element={<Hunts />} />
          </Routes>
        </ShellProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

afterEach(() => {
  vi.mocked(huntLead).mockReset();
  vi.mocked(startHuntConsole).mockReset();
  navigate.mockReset();
});

const press = async () => fireEvent.click(await screen.findByRole('button', { name: /^Hunt again: / }));

describe('Hunt again on a row of a lead hunt', () => {
  it('starts the hunt of the lead and opens it', async () => {
    vi.mocked(huntLead).mockResolvedValue({ hunt_id: 'H-7' });
    renderHunts();
    await press();
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/hunts/H-7', { state: { startedHunt: true } }));
    expect(huntLead).toHaveBeenCalledWith(6);
    expect(startHuntConsole).not.toHaveBeenCalled();
  });

  it('starts the console hunt of the objective when the server says that the lead is closed', async () => {
    vi.mocked(huntLead).mockRejectedValue(new ApiError('Lead 6 is closed.', 409, 'lead_is_closed'));
    vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-8' } as never);
    renderHunts();
    await press();
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/hunts/H-8', { state: { startedHunt: true } }));
    expect(startHuntConsole).toHaveBeenCalledWith(ROW.objective);
  });

  it('NEGATIVE CONTROL: a console hunt row starts the console hunt of its objective', async () => {
    vi.mocked(startHuntConsole).mockResolvedValue({ hunt_id: 'H-9' } as never);
    renderHunts({ ...ROW, kind: 'chat', leadId: null, objective: 'Hosts beaconing to rare external IPs' });
    await press();
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/hunts/H-9', { state: { startedHunt: true } }));
    expect(huntLead).not.toHaveBeenCalled();
  });
});
