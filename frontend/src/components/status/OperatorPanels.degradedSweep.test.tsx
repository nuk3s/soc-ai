// A blind auto-triage sweep must not render as a drained queue.
//
// Degraded-grid sweep, 2026-08-13 (G3): with the sensor unreachable, planning
// read nothing and returned the same shape a genuinely empty backlog returns —
// total=0, hunted=0, failed=0 — so this tile said "Last batch · 0 investigated"
// for the whole blind window. An analyst reads that as a calm night and moves
// on. The numbers cannot carry the difference, so the backend sends `degraded`
// and these tests pin that the two states render differently.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AutoTriageStatus } from '../../lib/api';
import { absTime, localTitle } from '../../lib/timeRange';

const triageStatus = vi.hoisted(() => ({ current: null as AutoTriageStatus | null }));

vi.mock('../../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../lib/api')>()),
  getAlerts: vi.fn().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 }),
  getDossierConflicts: vi.fn().mockResolvedValue({ pending: 0, rows: [] }),
  getQualityEvalStatus: vi.fn().mockResolvedValue({ running: false }),
  listInvestigations: vi.fn().mockResolvedValue({
    rows: [], total: 0, running: 0, truePositives: 0, totalAll: 0, active: false, limit: 100, offset: 0,
  }),
  getAutoTriageStatus: vi.fn(async () => triageStatus.current),
  getDataSources: vi.fn().mockResolvedValue({ sources: [] }),
  getQualityTrend: vi.fn().mockResolvedValue({ points: [] }),
  getHealth: vi.fn().mockResolvedValue(null),
  getDetectionTuningSummary: vi.fn().mockResolvedValue(null),
  // Setup-health card: unconditional on mount, so every Dashboard-rendering
  // test needs it named or the global fetch guard rejects loudly. Green here
  // (this file isn't about setup health), so the admin-only detail read is
  // never reached regardless of role.
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'analyst', status: '' }),
  getPreflight: vi.fn().mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-08-19T00:00:00+00:00' }),
  getPreflightDetail: vi.fn().mockResolvedValue({ rows: [], checked_at: '2026-08-19T00:00:00+00:00' }),
}));

import { OperatorPanels as Dashboard } from './OperatorPanels';

const BASE: AutoTriageStatus = {
  active: false,
  total: 0,
  hunted: 0,
  skipped: 0,
  failed: 0,
  finished_at: '2026-08-13T02:00:00+00:00',
  severities: ['critical', 'high'],
  note: null,
  current: null,
  tool_calls: 0,
};

const mount = async (s: AutoTriageStatus) => {
  triageStatus.current = s;
  render(
    <MemoryRouter initialEntries={['/']}>
      <Dashboard />
    </MemoryRouter>,
  );
  // The tile renders once the status resolves; either testid proves that.
  await screen.findByText('Auto-Investigate');
};

describe('Status auto-investigate tile — blind sweep vs quiet queue', () => {
  it('shows the degraded state when the sweep could not read the grid', async () => {
    await mount({ ...BASE, degraded: true, grid_errors: ['severity critical', 'severity high'] });
    expect(await screen.findByTestId('autotriage-degraded')).toBeTruthy();
    // ...and specifically NOT the clean "last batch" summary, which is the
    // false all-clear this whole finding is about.
    expect(screen.queryByTestId('autotriage-summary')).toBeNull();
  });

  it('states what the plan of the last batch left out (review 3, Q11)', async () => {
    await mount({ ...BASE, total: 25, hunted: 25, events_not_read: 40, pairs_over_cap: 2 });
    const line = await screen.findByTestId('autotriage-left-out');
    expect(line.textContent).toBe(
      'The plan did not read 40 alerts of these rules. It reads the newest 20 alerts of each rule. ' +
        'The cap of one sweep left out 2 alert pairs. The next sweep can take them.',
    );
  });

  it('shows the ordinary summary when the queue is genuinely drained', async () => {
    // Identical counters — the ONLY difference is `degraded`. If the tile ever
    // starts inferring the state from `total === 0` again, this pair breaks.
    await mount({ ...BASE, degraded: false, grid_errors: [] });
    expect(await screen.findByTestId('autotriage-summary')).toBeTruthy();
    expect(screen.queryByTestId('autotriage-degraded')).toBeNull();
  });

  it('keeps the last-batch summary when a half-blind sweep still investigated something', async () => {
    // Partial blindness is survivable by design: the readable severities are
    // swept. Replacing the summary with the note alone would under-claim work
    // that really happened — the analyst loses "5 investigated" and cannot tell
    // a partly-degraded sweep from one that read nothing at all.
    await mount({
      ...BASE,
      total: 8,
      hunted: 5,
      degraded: true,
      grid_errors: ['severity critical'],
    });
    expect(await screen.findByTestId('autotriage-degraded')).toBeTruthy();
    expect(screen.getByTestId('autotriage-summary')).toBeTruthy();
    // SH3: the sentence of the Status row for the same batch.
    expect(screen.getByTestId('autotriage-last-batch').textContent).toBe(
      'The last batch checked 8 alerts. It investigated 5.',
    );
  });

  // Usability study 2026-11-22, E3: the card read "0 investigated, 139
  // skipped." and Status read "The last run found no alert to investigate."
  // for one batch.
  it('states the last batch in the words of the Status row, with its finish time', async () => {
    await mount({ ...BASE, skipped: 139, skipped_reasons: { inherited: 94, already_triaged: 45 } });
    const summary = await screen.findByTestId('autotriage-summary');
    expect(screen.getByTestId('autotriage-last-batch').textContent).toBe(
      'The last batch checked 139 alerts. It investigated 0.',
    );
    expect(summary.textContent).toContain('It finished at 2026-08-13 02:00');
    expect(summary.textContent).not.toMatch(/\d+ skipped/);
  });

  it('counts the failed investigations after the sentence', async () => {
    await mount({ ...BASE, total: 3, hunted: 1, failed: 2 });
    expect((await screen.findByTestId('autotriage-last-batch')).textContent).toBe(
      'The last batch checked 3 alerts. It investigated 1. 2 investigations failed.',
    );
  });

  it('marks a running sweep degraded too, without hiding its progress', async () => {
    await mount({
      ...BASE,
      active: true,
      total: 4,
      hunted: 1,
      finished_at: null,
      degraded: true,
      grid_errors: ['severity critical'],
    });
    expect(await screen.findByTestId('autotriage-degraded')).toBeTruthy();
    expect(screen.getByText(/tool calls/)).toBeTruthy();
  });
});

// Owner rule: every page shows UTC. The note of a degraded sweep dates the
// sweep it describes (R1-D11). The Dashboard test of these times went with
// that page (design refresh review, R27).
describe('Status Auto-Investigate times', () => {
  const at = new Date(Date.now() - 23 * 60_000).toISOString();

  it('dates the last batch in UTC, with the age and the local time in the tooltip', async () => {
    await mount({ ...BASE, finished_at: at });
    const t = await screen.findByTestId('autotriage-last-batch-time');
    expect(t.getAttribute('dateTime')).toBe(at);
    expect(t.textContent).toBe(absTime(at));
    expect(t.textContent!.endsWith(' UTC')).toBe(true);
    expect(t.getAttribute('title')).toBe(`23 minutes ago. ${localTitle(at)}`);
  });

  it('dates a degraded sweep in UTC', async () => {
    await mount({ ...BASE, finished_at: at, degraded: true, grid_errors: ['severity high'] });
    const note = await screen.findByTestId('autotriage-degraded');
    expect(note.textContent).toContain('could not read the grid for 1 of its queries');
    const t = within(note).getByTestId('autotriage-degraded-time');
    expect(t.getAttribute('dateTime')).toBe(at);
    expect(t.textContent!.endsWith(' UTC')).toBe(true);
    expect(t.getAttribute('title')).toBe(`23 minutes ago. ${localTitle(at)}`);
  });

  it('says that no batch has run', async () => {
    await mount({ ...BASE, finished_at: null });
    expect(await screen.findByText('No Auto-Investigate batch has run since soc-ai started.')).toBeTruthy();
    // NEGATIVE CONTROL. No batch time shows with no batch.
    expect(screen.queryByTestId('autotriage-last-batch-time')).toBeNull();
  });

  // NEGATIVE CONTROL. A running degraded sweep has no finish time, and its
  // note states the present.
  it('states a running degraded sweep with no time', async () => {
    await mount({
      ...BASE,
      active: true,
      total: 4,
      hunted: 1,
      finished_at: null,
      degraded: true,
      grid_errors: ['severity critical'],
    });
    const note = await screen.findByTestId('autotriage-degraded');
    expect(note.textContent).toContain('This sweep cannot read the grid for 1 of its queries.');
    expect(within(note).queryByTestId('autotriage-degraded-time')).toBeNull();
  });
});

// Walk 3 (2026-12-06, shell-x6): "Running 1/0, 0 tool calls" did not say
// what the numbers count. Each number has its label.
describe('Status Auto-Investigate progress', () => {
  it('labels each number of a running batch', async () => {
    await mount({ ...BASE, active: true, total: 4, hunted: 1, finished_at: null, tool_calls: 1 });
    expect((await screen.findByTestId('autotriage-progress')).textContent).toBe('1 of 4 alerts · 1 tool call');
  });
});

// Walk 3 (2026-12-06, shell-x6): Enrichment posture stood alone beside an
// empty half. With an odd count of half panels, Auto-Investigate takes the
// full width, so each row is whole.
describe('Status operator panel rows', () => {
  it('gives Auto-Investigate the full width beside an odd count of half panels', async () => {
    await mount(BASE);
    const panel = screen.getByText('Auto-Investigate').closest('.rounded-panel')!;
    expect(panel.className).toMatch(/md:col-span-2/);
    // NEGATIVE CONTROL: the other half panels keep half the width.
    const enrichment = screen.getByText('Enrichment posture').closest('.rounded-panel')!;
    expect(enrichment.className).not.toMatch(/md:col-span-2/);
  });
});
