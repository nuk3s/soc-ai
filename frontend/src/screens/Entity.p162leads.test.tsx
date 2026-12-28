// HHC-01, decision D-39: the entity page mounts the Leads strip, so its rows
// read the chip of the verdicts and never the "Malicious" of the hunt answer.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getEntity: vi.fn(() =>
    Promise.resolve({
      value: 'svc_sql',
      kind: 'host',
      timeline: [],
      summary: { investigationCount: 0, huntFindingCount: 0, latestVerdict: null },
    }),
  ),
  resolveMachine: vi.fn(() => Promise.reject(new Error('No machine holds this value.'))),
  getObservations: vi.fn(() => Promise.resolve({ entity: 'svc_sql', days: 7, observations: [] })),
  getHostActivity: vi.fn(() => new Promise(() => {})),
  getLeads: vi.fn(),
}));

import { getLeads, type Lead } from '../lib/api';
import { Entity } from './Entity';

const lead = (id: number, hunt_outcome: string): Lead =>
  ({
    id,
    status: 'hunting',
    formed_at: new Date(Date.now() - 3_600_000).toISOString(),
    updated_at: null,
    entities: [['user', 'svc_sql']],
    kinds: ['alert'],
    weight_at_formation: 0.91,
    scope_count: 1,
    hunt_id: `H-${id}`,
    hunt_status: 'complete',
    hunt_outcome,
    hunt_answer: 'Malicious: the activity of svc_sql answers the question.',
    shadow: false,
    single_signal: false,
    observations: [],
  }) as unknown as Lead;

it('shows the chip of the verdicts over the answer "Malicious" on the entity page', async () => {
  vi.mocked(getLeads).mockResolvedValue([lead(12, 'no_threat_confirmed'), lead(13, 'threats_confirmed')]);
  render(
    <MemoryRouter initialEntries={['/entity/svc_sql']}>
      <Routes>
        <Route path="/entity/:value" element={<Entity />} />
      </Routes>
    </MemoryRouter>,
  );
  const row = await screen.findByTestId('lead-12');
  const pill = within(row).getByTestId('lead-status');
  expect(pill.textContent).toBe('No threat');
  expect(pill).toHaveAttribute('data-tone', 'ok');
  expect(within(row).getByTestId('lead-hunt-result-12').textContent).toBe(
    'Each threat finding of the hunt is a false positive. Hunt answer: malicious.',
  );
  // NEGATIVE CONTROL: a confirmed threat keeps its red chip.
  const threat = within(screen.getByTestId('lead-13')).getByTestId('lead-status');
  expect(threat.textContent).toBe('Threat confirmed');
  expect(threat).toHaveAttribute('data-tone', 'threat');
});
