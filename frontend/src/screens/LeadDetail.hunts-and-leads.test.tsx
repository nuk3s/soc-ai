// The panel Related leads after the second visual dogfood (lane
// hunts-and-leads, review 1). Every address is a documentation address.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { LeadDetail } from './LeadDetail';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getLead: vi.fn(),
    getNeedsYou: vi.fn().mockResolvedValue({ unread_shadow_hits: 0, leads_needing_decision: 0, total: 0 }),
    resolveMachine: vi.fn().mockRejectedValue(new Error('no machine')),
    getMachine: vi.fn().mockRejectedValue(new Error('no machine')),
    listMachines: vi.fn().mockResolvedValue({ rows: [], total: 0 }),
  };
});
import { getLead } from '../lib/api';
import { ShellProvider } from '../shell/ShellContext';

const PILL = {
  status: 'hunting',
  hunt_status: 'complete',
  hunt_outcome: 'clean',
  hunt_outcome_label: 'No threat found',
  true_positive_alerts: 1,
};
const page = (id: number, over: Record<string, unknown> = {}, related: Record<string, unknown>[] = []) => ({
  id,
  formed_at: '2026-12-20T10:00:00Z',
  entities: [['host', '192.0.2.8']],
  kinds: ['alert'],
  weight_at_formation: 1,
  weight_now: 1,
  scope_count: 1,
  hunt_id: `H-${id}`,
  shadow: false,
  single_signal: false,
  dismiss_reasons: [],
  decisions: [],
  observations: [],
  hunts: [],
  promoted_findings: [],
  related: related.map((r) => ({ entities: [['host', '192.0.2.9']], reason: 'same analytic within 24 h', formed_at: null, ...r })),
  ...PILL,
  ...over,
});

async function pills(lead: unknown) {
  vi.mocked(getLead).mockResolvedValue(lead as never);
  const { unmount } = render(
    <MemoryRouter initialEntries={['/leads/8']}>
      <ShellProvider>
        <Routes>
          <Route path="/leads/:id" element={<LeadDetail />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
  const chip = (box: HTMLElement) => {
    const el = within(box).getByTestId('lead-status');
    return { words: el.textContent, tone: el.dataset.tone };
  };
  const header = chip(await screen.findByTestId('lead-brief'));
  const row = screen.queryByTestId('related-lead-9');
  const found = { header, related: row && chip(row) };
  unmount();
  return found;
}

describe('HHC2-02, E-18: a lead has one name on its page and in Related leads', () => {
  it.each([
    ['a true positive alert', {}, 'Hunt found no threat', 'neutral'],
    ['verdicts that found no threat', { hunt_outcome: 'no_threat_confirmed', hunt_outcome_label: 'No threat confirmed' }, 'Hunted · No threat confirmed', 'neutral'],
    ['an earlier threat', { hunt_threat_count: 1 }, 'Hunted · Earlier threat', 'threat'],
    ['a confirmed threat', { hunt_outcome: 'threats_confirmed' }, 'Hunted · Threat confirmed', 'threat'],
    ['a hunt that investigates its findings', { hunt_status: 'investigating', hunt_outcome: 'investigating' }, 'In progress', 'info'],
    ['a reopened lead', { status: 'open', hunt_status: null, hunt_outcome: null, hunt_outcome_label: null, reopened: true }, 'Reopened', 'neutral'],
    ['NEGATIVE CONTROL: no true positive alert', { true_positive_alerts: 0 }, 'Hunted · No threat', 'ok'],
  ])('%s', async (_name, over, words, tone) => {
    const row = { lead_id: 9, ...PILL, ...over };
    expect((await pills(page(8, {}, [row]))).related).toEqual({ words, tone });
    expect((await pills(page(9, over))).header).toEqual({ words, tone });
  });
});
