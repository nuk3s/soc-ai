// The live line of the Auto-Investigate panel (dogfood 2, WK2-04). It counted
// tool calls, gave a bare "52 skipped" and printed a rule name with no label.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AutoTriageStatus } from '../../lib/api';

const triageStatus = vi.hoisted(() => ({ current: null as AutoTriageStatus | null }));

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 500, offset: 0,
  }),
  getAutoTriageStatus: vi.fn(async () => triageStatus.current),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-11-22T00:00:00+00:00' }),
}));

import { OperatorPanels } from './OperatorPanels';

const LIVE: AutoTriageStatus = {
  active: true,
  total: 8,
  hunted: 1,
  skipped: 55,
  skipped_reasons: { already_triaged: 52, running: 3 },
  failed: 0,
  finished_at: null,
  severities: ['critical', 'high'],
  note: null,
  current: 'ET INFO Video Meeting Client Session',
  tool_calls: 4,
};

async function panel(over: Partial<AutoTriageStatus> = {}) {
  triageStatus.current = { ...LIVE, ...over };
  render(
    <MemoryRouter>
      <OperatorPanels />
    </MemoryRouter>,
  );
  const progress = await screen.findByTestId('autotriage-progress');
  return { progress, box: progress.closest('.rounded-panel') as HTMLElement };
}

describe('Auto-Investigate during a sweep', () => {
  it('states the count, the skip reasons and the label of the rule, and no tool call', async () => {
    const { progress, box } = await panel();
    expect(progress.textContent).toBe('1 of 8 alerts investigated');
    expect(screen.getByTestId('autotriage-skipped').textContent).toBe('52 already triaged · 3 in progress');
    const now = screen.getByTestId('autotriage-now');
    expect(now.textContent).toBe('Now: ET INFO Video Meeting Client Session');
    expect(now.className).not.toContain('font-mono');
    expect(box.textContent).not.toMatch(/tool call|skipped/);
  });

  it('keeps the earlier verdicts and the failures beside the count', async () => {
    const { progress } = await panel({ hunted: 3, prior_covered: 2, failed: 1 });
    expect(progress.textContent).toBe('3 of 8 alerts investigated · 2 from earlier verdicts · 1 failed');
  });

  // NEGATIVE CONTROL. With no reason the bare count is the only fact.
  it('keeps the bare count of an older server that sends no reason', async () => {
    const { progress } = await panel({ skipped_reasons: undefined });
    expect(progress.textContent).toBe('1 of 8 alerts investigated · 55 skipped');
    expect(screen.queryByTestId('autotriage-skipped')).toBeNull();
  });

  it('says that the sweep investigates none when it has no alert left', async () => {
    const { progress, box } = await panel({ total: 0, hunted: 0, skipped: 139, skipped_reasons: { inherited: 139 }, current: null });
    expect(progress.textContent).toBe('It checked 139 alerts. It investigates none.');
    expect(box.textContent).not.toContain('0 of 0');
  });
});
