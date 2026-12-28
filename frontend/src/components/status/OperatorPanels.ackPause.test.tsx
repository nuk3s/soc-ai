// Walk 2026-12-12, state D: the jobs row of Status said that automatic
// acknowledge was paused and that 10 alerts waited. The Auto-Investigate panel
// on the same page said "The last batch checked 6 alerts. It investigated 0."
// and nothing of the pause. The panel now reads the pause fields of
// GET /api/v1/auto-triage and states the pause in the words of the jobs row.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AutoTriageStatus } from '../../lib/api';
import { utcStamp } from '../../lib/timeRange';

const triageStatus = vi.hoisted(() => ({ current: null as AutoTriageStatus | null }));

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 100, offset: 0,
  }),
  getAutoTriageStatus: vi.fn(async () => triageStatus.current),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-12-12T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: [], checked_at: '2026-12-12T00:00:00+00:00' }),
}));

import { OperatorPanels } from './OperatorPanels';

const MIN = 60_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const BASE: AutoTriageStatus = {
  active: false,
  total: 6,
  hunted: 0,
  skipped: 6,
  failed: 0,
  finished_at: iso(MIN),
  severities: ['critical', 'high'],
  note: null,
  current: null,
  tool_calls: 0,
  skipped_reasons: { already_triaged: 3, inherited: 2, retry_wait: 1 },
};

const mount = async (s: AutoTriageStatus) => {
  triageStatus.current = s;
  render(
    <MemoryRouter>
      <OperatorPanels />
    </MemoryRouter>,
  );
  await screen.findByTestId('autotriage-summary');
};

describe('the Auto-Investigate panel and the write pause', () => {
  it('states the pause in the words of the jobs row, in the fault colour', async () => {
    const since = iso(10 * MIN);
    const until = iso(-20 * MIN);
    await mount({
      ...BASE,
      inherited_refused: { ack_paused: 10 },
      ack_paused_since: since,
      ack_paused_until: until,
      ack_pause_cause: 'audit',
    });
    const note = await screen.findByTestId('autotriage-ack-paused');
    expect(note.textContent).toContain(
      `soc-ai paused automatic acknowledge at ${utcStamp(since)}. soc-ai cannot write the audit trail. ` +
        `10 alerts wait for automatic acknowledge. soc-ai tests one acknowledge at ${utcStamp(until)}.`,
    );
    expect(note.querySelector('[data-tone]')?.getAttribute('data-tone')).toBe('threat');
    // The record of the last batch stays below the note.
    expect(screen.getByTestId('autotriage-last-batch')).toBeTruthy();
  });

  it('states a pause with the cause "grid" in the same form', async () => {
    await mount({
      ...BASE,
      inherited_refused: { ack_paused: 1 },
      ack_paused_since: iso(10 * MIN),
      ack_paused_until: iso(-MIN),
      ack_pause_cause: 'grid',
    });
    const note = await screen.findByTestId('autotriage-ack-paused');
    expect(note.textContent).toContain('Security Onion did not accept an acknowledge or did not answer it.');
    expect(note.textContent).toContain('1 alert waits for automatic acknowledge.');
  });

  it('NEGATIVE CONTROL: no open pause, no note', async () => {
    await mount({ ...BASE, ack_paused_since: null, ack_paused_until: null, ack_pause_cause: null });
    expect(screen.queryByTestId('autotriage-ack-paused')).toBeNull();
  });
});
