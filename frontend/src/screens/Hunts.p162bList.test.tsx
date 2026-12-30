// The Hunts list in a narrow window (visual dogfood of 1.6.2, second pass).
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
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
  outcome: 'no_answer',
  outcome_label: 'No answer',
  ...over,
});

let media: { mockRestore: () => void } | undefined;

async function show(hunt: HuntRow, width = 1440) {
  media = vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => {
    const floor = Number(/min-width: (\d+)px/.exec(query)?.[1] ?? 0);
    return { matches: width >= floor, media: query, addEventListener: () => {}, removeEventListener: () => {} } as never;
  });
  vi.mocked(getHunts).mockResolvedValue([hunt]);
  render(
    <MemoryRouter initialEntries={['/hunts?tab=hunts']}>
      <ShellProvider>
        <Hunts />
      </ShellProvider>
    </MemoryRouter>,
  );
  return screen.findByTestId('hunt-row');
}

afterEach(() => {
  cleanup();
  media?.mockRestore();
});

const tracks = (el: HTMLElement) => el.style.gridTemplateColumns.match(/minmax\([^)]*\)|\S+/g) ?? [];

describe('HHC2-15: the status of a hunt in a narrow window', () => {
  it.each([
    [390, true],
    [767, true],
    [768, false],
    [1440, false],
  ])('at %i px it stands under the objective: %s', async (width, under) => {
    const r = await show(row({ degraded: 'no_reasoning_trace' }), width);
    const head = screen.getByTestId('hunts-table-head');
    // One status in the row, at each width.
    const status = within(r).getAllByTestId('hunt-status');
    expect(status).toHaveLength(1);
    const title = within(r).getByTestId('hunt-title-cell');
    expect(title.contains(status[0])).toBe(under);
    // The mark of a degraded hunt stays beside the status.
    expect(title.contains(within(r).getByTestId('hunt-degraded-H1'))).toBe(under);
    expect(within(head).queryAllByText('Status')).toHaveLength(under ? 0 : 1);
    // The head and the row have one cell for each track.
    expect(tracks(head)).toEqual(tracks(r));
    expect(head.children).toHaveLength(tracks(head).length);
    expect(r.children).toHaveLength(tracks(r).length);
  });
});

describe('HHC-28: the chip of a hunt with a confirmed threat', () => {
  const threat = (label: string | undefined, over: Partial<HuntRow> = {}) =>
    row({ outcome: 'threats_confirmed', outcome_label: label, ...over });

  it('states the outcome, and the hover keeps the count sentence', async () => {
    const label = '1 confirmed, 0 need more info, of 1 threat finding';
    const r = await show(threat(label));
    const status = within(r).getByTestId('hunt-status');
    expect(status.textContent).toBe('1 threat finding confirmed');
    expect(status.getAttribute('data-tone')).toBe('threat');
    expect(status.getAttribute('title')).toContain(label);
    // One threat finding: the sentence adds no fact to the chip.
    expect(within(r).queryByTestId('hunt-status-counts')).toBeNull();
  });

  // The separator before HHC-32 stays readable: an older server writes it.
  it.each([
    '2 confirmed, 1 needs more info, of 3 threat findings',
    '2 confirmed \u00b7 1 needs more info \u00b7 of 3 threat findings',
  ])('puts the counts of more than one finding on the second line: %s', async (label) => {
    const r = await show(threat(label));
    const status = within(r).getByTestId('hunt-status');
    expect(status.getAttribute('data-tone')).toBe('threat');
    expect(within(status).getByTestId('hunt-status-outcome').textContent).toBe('2 threat findings confirmed');
    expect(within(status).getByTestId('hunt-status-counts').textContent).toBe(label);
  });

  it('writes the same words from the counts of a row with no label', async () => {
    const r = await show(
      threat(undefined, { findingCount: 4, threatFindingCount: 4, findingsTotal: 4, findingsInvestigated: 4, findingsConfirmed: 3 }),
    );
    expect(within(r).getByTestId('hunt-status-outcome').textContent).toBe('3 threat findings confirmed');
    expect(within(r).getByTestId('hunt-status-counts').textContent).toBe(
      '3 confirmed, 1 needs more info, of 4 threat findings',
    );
  });

  it('keeps the counts beside an answer that opposes the verdicts', async () => {
    const label = '1 confirmed, 1 needs more info, of 2 threat findings';
    const r = await show(threat(label, { assessment: 'no_malicious_indication' }));
    const status = within(r).getByTestId('hunt-status');
    expect(status.getAttribute('data-split')).toBe('verdicts');
    expect(within(status).getByTestId('hunt-status-outcome').textContent).toBe('1 threat finding confirmed');
    expect(within(status).getByTestId('hunt-status-counts').textContent).toBe(label);
    expect(status.getAttribute('title')).toContain('Hunt answer: No malicious indication.');
  });

  it('NEGATIVE CONTROL: a label with no count keeps its words', async () => {
    const r = await show(threat('Threats confirmed'));
    expect(within(r).getByTestId('hunt-status').textContent).toBe('Threats confirmed');
  });
});
