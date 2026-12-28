// A running re-run (dogfood 2026-10-06, first hour W11). The display stayed
// on "4 steps · tool calls 0 · Working…" for minutes with no estimate. It now
// names the step and states how long runs on this grid take. The control: a
// store with too few runs gives the plain range.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { Investigation, runEstimate } from './Investigation';

const inv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Rule',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict: 'untriaged',
    conf: 0,
    rationale: '',
    summary: [],
    status: 'investigating',
    elapsedLabel: '0m 40s',
    elapsedSec: 40,
    actions: [],
    timeline: [{ id: 's1', group: 'Prefetch & pivots', title: 'Alert context', time: '00:01', detail: '' }],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

describe('a running run', () => {
  it('names the step and states the estimate from the store', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={inv({
            currentStep: 'soc-ai searches the events',
            typicalRun: { lowMin: 2, highMin: 5, medianMin: 3, samples: 20 },
          })}
          layout="drawer"
        />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('running-now').textContent).toContain('Now soc-ai searches the events.');
    expect(screen.getByTestId('running-estimate').textContent).toContain(
      'An investigation on this grid takes 2 to 5 minutes. The median of the last 20 investigations is 3 minutes.',
    );
  });

  it('control: with no store estimate it gives the plain range', () => {
    expect(runEstimate(null)).toBe('An investigation takes 1 to 5 minutes.');
    expect(runEstimate({ lowMin: 3, highMin: 3, medianMin: 3, samples: 4 })).toBe(
      'An investigation on this grid takes about 3 minutes. The median of the last 4 investigations is 3 minutes.',
    );
  });

  // Panel 1.6.2, F4: the grid stalled, each failed step had a green tick, and
  // the page said "1 to 5 minutes" for nine minutes.
  const mount = (over: Partial<Inv>) =>
    render(
      <MemoryRouter>
        <Investigation inv={inv(over)} layout="drawer" />
      </MemoryRouter>,
    );

  it('marks a step that failed and gives it no tick', () => {
    mount({
      timeline: [
        { id: 's1', group: 'Prefetch & pivots', title: 'Alert context', time: '', detail: '' },
        { id: 's2', group: 'Tool calls', title: 'Event search: failed: no answer', time: '', detail: '', failed: true },
        // The title of a follow-up check never says that it failed.
        { id: 's3', group: 'Tool calls', title: 'Follow-up check: Which hosts did it reach?', time: '', detail: '', failed: true },
      ],
    });
    const failed = screen.getAllByTestId('running-step-failed').map((el) => el.textContent);
    expect(failed).toEqual(['Event search could not run', 'Follow-up check could not run']);
    expect(screen.getAllByText('✓')).toHaveLength(1);
  });

  it('gives no tick to a step that still waits for its answer', () => {
    mount({
      timeline: [
        { id: 's1', group: 'Tool calls', title: 'Event search: 4 matches', time: '', detail: '' },
        { id: 's2', group: 'Tool calls', title: 'Zeek logs: running', time: '', detail: '' },
      ],
    });
    expect(screen.getByTestId('running-block')).toHaveTextContent('Zeek logs: running');
    expect(screen.getAllByText('✓')).toHaveLength(1);
  });

  it('replaces the estimate after a read of the grid failed', () => {
    mount({ gridReadsFailed: 3, runLimitMinutes: 15 });
    const line = screen.getByTestId('running-estimate').textContent;
    expect(line).toContain('3 reads of the grid failed. The investigation can take up to 15 minutes.');
    expect(line).not.toContain('1 to 5 minutes');
  });

  it('NEGATIVE CONTROL: with each read answered it keeps the ticks and the estimate', () => {
    mount({ gridReadsFailed: 0, runLimitMinutes: 15 });
    expect(screen.queryByTestId('running-step-failed')).toBeNull();
    expect(screen.getByTestId('running-estimate').textContent).toContain('1 to 5 minutes');
  });
});
