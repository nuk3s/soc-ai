// The names of the checks (dogfood 2, SS2-14). Setup health wrote "security
// onion" and "elasticsearch" under a panel that writes the product names.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

const ROWS = vi.hoisted(() => [
  { name: 'security onion', status: 'FAIL', detail: 'unreachable', hint: '' },
  { name: 'elasticsearch', status: 'FAIL', detail: 'unreachable', hint: '' },
  { name: 'audit writes', status: 'WARN', detail: 'late', hint: '' },
]);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getApiKeys: vi.fn().mockResolvedValue([]),
  getAutoTriageStatus: vi.fn().mockResolvedValue({ active: false, hunted: 0, total: 0 }),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getMe: vi.fn().mockResolvedValue({ username: 'root', role: 'admin', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'red', failing: 2, warned: 1, checked_at: '2026-11-22T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: ROWS, checked_at: '2026-11-22T00:00:00+00:00' }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 500, offset: 0,
  }),
}));

import { checkName } from '../lib/doctorFix';
import { DoctorList } from './DoctorList';
import { OperatorPanels } from './status/OperatorPanels';

describe('the names of the checks', () => {
  it.each([
    ['security onion', 'Security Onion'],
    ['elasticsearch', 'Elasticsearch'],
    ['tls', 'TLS'],
    ['pcap key', 'PCAP key'],
    ['store fts5', 'Store FTS5'],
    ['audit write grant', 'Audit write grant'],
    ['', ''],
  ])('%s reads %s', (wire, shown) => {
    expect(checkName(wire)).toBe(shown);
  });

  it('Setup health on Status shows them', async () => {
    render(
      <MemoryRouter>
        <OperatorPanels />
      </MemoryRouter>,
    );
    const rows = await screen.findAllByTestId('setup-health-row');
    expect(rows.map((r) => r.querySelector('[data-part="name"]')?.textContent)).toEqual([
      'Security Onion',
      'Elasticsearch',
      'Audit writes',
    ]);
  });

  it('Diagnostics shows them, and keeps the wire name as the id of the row', async () => {
    render(<DoctorList />);
    const li = await screen.findByTestId('doctor-row-security onion');
    expect(within(li).getByText('Security Onion')).toBeInTheDocument();
  });
});
