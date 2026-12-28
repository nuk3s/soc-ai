// Review 2 E3: a lead row read "10.20.10.12 Lead 5" while the lead page
// named the machine. A lead stores its host entity as the address of the
// observation. The server sends the host name of each machine entity, and
// the row names the host with the address after it.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
}));

import { getLeadCounts, getLeads, type Lead } from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { LeadsStrip } from './LeadsStrip';

const iso = new Date(Date.now() - 3_600_000).toISOString();

const lead = (id: number, entities: [string, string][], names?: Record<string, string>): Lead => ({
  id,
  status: 'open',
  formed_at: iso,
  updated_at: iso,
  entities,
  machine_names: names,
  kinds: ['novel_process', 'off_hours'],
  weight_at_formation: 0.9,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
});

beforeEach(() => {
  vi.mocked(getLeads)
    .mockReset()
    .mockResolvedValue([
      lead(5, [['ip', '192.0.2.12']], { '192.0.2.12': 'ws-it-02' }),
      lead(4, [['ip', '192.0.2.50']]),
      lead(3, [['host', 'dc-02']], { 'dc-02': 'dc-02' }),
    ]);
  vi.mocked(getLeadCounts).mockReset().mockResolvedValue(leadCountsOf(() => 3));
});

describe('LeadsStrip: the machine of a lead row', () => {
  it('names the host with the address after it, and keeps the address with no name', async () => {
    render(
      <MemoryRouter>
        <LeadsStrip status="all" />
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByTestId('lead-machine-5')).toBeTruthy());
    expect(screen.getByTestId('lead-machine-5').textContent).toBe('ws-it-02 192.0.2.12');
    // NEGATIVE CONTROL: a lead with no host name keeps its address.
    expect(screen.getByTestId('lead-machine-4').textContent).toBe('192.0.2.50');
  });

  // Panel of 1.6.2, L14: the link read "10.20.10.24Lead 8" and
  // "dc-02 dc-02Lead 2".
  it('holds a space before the lead number, and names a machine once', async () => {
    render(
      <MemoryRouter>
        <LeadsStrip status="all" />
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByTestId('lead-headline-5')).toBeTruthy());
    expect(screen.getByTestId('lead-headline-5').textContent).toBe('ws-it-02 192.0.2.12 Lead 5');
    expect(screen.getByTestId('lead-headline-4').textContent).toBe('192.0.2.50 Lead 4');
    expect(screen.getByTestId('lead-headline-3').textContent).toBe('dc-02 Lead 3');
  });
});
