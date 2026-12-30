// A failed tool call in the timeline (dogfood 2026-10-06, W4). The raw error
// "Event search: failed: unknown or forbidden field" leaked into the
// timeline. It now folds as "A follow-up check could not run" with the error
// behind the toggle. The negative control: a tool call that worked keeps its
// title.
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { renderOpen as render } from '../test/openFolds';
import { Investigation, failedToolStep } from './Investigation';

const RAW = "Event search: failed: unknown or forbidden field: 'system.auth.ssh.event'";

const inv = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: 'SSH',
  kind: 'suricata',
  host: '192.0.2.1',
  ip: '—',
  verdict: 'false_positive',
  conf: 0.7,
  rationale: 'Benign.',
  summary: [{ t: 'text', v: 'x' }],
  status: 'complete',
  elapsedLabel: '1m',
  actions: [],
  timeline: [
    { id: 's1', group: 'Tool calls', title: RAW, time: '00:01', detail: 'query: {"q":"x"}' },
    { id: 's2', group: 'Tool calls', title: 'Event search: 4 events', time: '00:02', detail: 'result: 4' },
  ],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

describe('a failed tool call', () => {
  it('folds as a check that could not run, with the error behind the toggle', () => {
    render(
      <MemoryRouter>
        <Investigation inv={inv} layout="page" />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('failed-check').textContent).toBe('A follow-up check could not run');
    expect(screen.queryByText(RAW)).toBeNull();
    fireEvent.click(screen.getByText('Show the error'));
    expect(screen.getByText(/unknown or forbidden field/)).toBeTruthy();
    // The error of a check is data, so it stays in mono (triage-x15).
    expect(screen.getByTestId('timeline-detail').getAttribute('data-form')).toBe('data');
    // Negative control: the call that worked keeps its title.
    expect(screen.getByText('Event search: 4 events')).toBeTruthy();
  });

  // Panel 1.6.2, U2: a failed step had the icon and the colour of the others.
  it('marks a failed step and a refused step, and leaves a good step calm', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={{
            ...inv,
            timeline: [
              // The server drops the prefix "failed" from such a title.
              { id: 'a', group: 'Tool calls', title: 'Zeek logs: could not parse the filter', time: '', detail: 'x', failed: true },
              { id: 'b', group: 'Validators', title: 'Citations resolve', time: '', detail: '' },
              { id: 'c', group: 'Tool calls', title: 'Zeek logs: refused', time: '', detail: 'refused: bad', refused: true },
              { id: 'd', group: 'Validators', title: 'Evidence check', time: '', detail: '' },
              { id: 'e', group: 'Tool calls', title: 'Event search: 4 events', time: '', detail: '' },
            ],
          } as unknown as Inv}
          layout="page"
        />
      </MemoryRouter>,
    );
    const checks = screen.getAllByTestId('failed-check');
    expect(checks.map((c) => c.textContent)).toEqual([
      'A follow-up check could not run',
      'soc-ai refused a follow-up check',
    ]);
    for (const check of checks) {
      expect(check.className).toContain('text-warn');
      expect(check.closest('button')!.querySelector('.lucide-triangle-alert')).not.toBeNull();
    }
    const good = screen.getByText('Event search: 4 events').closest('button')!;
    expect(good.querySelector('.lucide-triangle-alert')).toBeNull();
  });

  it('counts the checks that could not run on the closed row of queries', () => {
    const query = (id: string, over: object = {}) => ({ id, group: 'Tool calls', title: `Event search: ${id}`, time: '', detail: '', ...over });
    const mountWith = (timeline: object[]) =>
      render(
        <MemoryRouter>
          <Investigation inv={{ ...inv, timeline } as unknown as Inv} layout="page" />
        </MemoryRouter>,
      );
    const { unmount } = mountWith([
      query('q1'),
      query('q2', { failed: true }),
      query('q3', { refused: true }),
      { id: 'f', group: 'Tool calls', title: 'Follow-up check: Which hosts?', time: '', detail: '', failed: true },
    ]);
    const row = screen.getByTestId('timeline-queries');
    expect(row).toHaveTextContent('4 follow-up queries · 3 could not run');
    expect(screen.getByTestId('timeline-queries-failed').className).toContain('text-warn');
    unmount();
    // NEGATIVE CONTROL: a fold of good queries states no failure.
    mountWith([query('q1'), query('q2'), query('q3')]);
    expect(screen.getByTestId('timeline-queries')).toHaveTextContent('3 follow-up queries');
    expect(screen.queryByTestId('timeline-queries-failed')).toBeNull();
  });

  it('reads only a failed tool call as failed', () => {
    // A refused write stands under Decision, and it is no follow-up check.
    expect(failedToolStep({ group: 'Decision', title: 'Acknowledge: refused', refused: true })).toBeNull();
    expect(failedToolStep({ group: 'Tool calls', title: 'Zeek logs: refused' })).toEqual({ tool: 'Zeek logs', refused: true });
    expect(failedToolStep({ group: 'Tool calls', title: RAW })).toEqual({ tool: 'Event search', refused: false });
    expect(failedToolStep({ group: 'Tool calls', title: 'Prevalence: rare' })).toBeNull();
    expect(failedToolStep({ group: 'Validators', title: 'Citations: failed: 1' })).toBeNull();
    // The server marks a step whose title does not say it (panel 1.6.2, F4).
    const check = { group: 'Tool calls' as const, title: 'Follow-up check: Which hosts did it reach?' };
    expect(failedToolStep({ ...check, failed: true })).toEqual({ tool: 'Follow-up check', refused: false });
    expect(failedToolStep(check)).toBeNull();
  });
});

// Dogfood 2026-10-06, first hour C2: the timeline groups read as build terms.
describe('the timeline group labels', () => {
  it('read in analyst words', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={{
            ...inv,
            timeline: [
              { id: 'p', group: 'Prefetch & pivots', title: 'Alert context', time: '', detail: '' },
              { id: 'v', group: 'Validators', title: 'Citations resolve', time: '', detail: '' },
            ],
          }}
          layout="page"
        />
      </MemoryRouter>,
    );
    const labels = screen.getAllByTestId('timeline-group').map((n) => n.textContent);
    expect(labels).toEqual(['Context gathered', 'Checks']);
    // Negative control: no build term is on screen.
    expect(screen.queryByText('Prefetch & pivots')).toBeNull();
    expect(screen.queryByText('Validators')).toBeNull();
  });
});

// triage-x15 (review 2026-12-06): an open step printed the prose of the
// model in mono. Mono is for data only.
describe('the open detail of a timeline step', () => {
  it('reads prose in sans, and a JSON detail in mono', () => {
    const prose = 'The payload is a benign probe. The rule is noisy.';
    render(
      <MemoryRouter>
        <Investigation
          inv={{
            ...inv,
            timeline: [
              { id: 'p1', group: 'Verdict', title: 'Verdict reached', time: '00:03', detail: prose },
              { id: 'j1', group: 'Tool calls', title: 'Event search: 2 events', time: '00:04', detail: '{"hits": 2}' },
            ],
          } as unknown as Inv}
          layout="page"
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByText('Verdict reached'));
    const detail = screen.getByTestId('timeline-detail');
    expect(detail.getAttribute('data-form')).toBe('prose');
    expect(detail.className).not.toContain('font-mono');
    fireEvent.click(screen.getByText('Verdict reached'));
    // NEGATIVE CONTROL: a JSON detail is data.
    fireEvent.click(screen.getByText('Event search: 2 events'));
    expect(screen.getByTestId('timeline-detail').getAttribute('data-form')).toBe('data');
  });
});

// shell-product-z1 (review 2026-12-06): a step row drew a down chevron at
// its right end while closed. The fold mark of the console is a right
// chevron before the words that turns down when the fold is open.
describe('the fold mark of a timeline step', () => {
  it('leads the row as a right chevron and turns on open', async () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={{
            ...inv,
            timeline: [
              { id: 'p1', group: 'Verdict', title: 'Verdict reached', time: '00:03', detail: 'Benign.' },
            ],
          } as unknown as Inv}
          layout="page"
        />
      </MemoryRouter>,
    );
    const row = screen.getByText('Verdict reached').closest('button')!;
    const mark = row.querySelector('[data-testid="timeline-fold-mark"]')!;
    // The mark is the first child of the row, before the words.
    expect(row.firstElementChild).toBe(mark);
    expect(mark.querySelector('svg')!.getAttribute('class')).toContain('lucide-chevron-right');
    expect(mark.querySelector('svg')!.getAttribute('class')).not.toContain('rotate-90');
    expect(row.getAttribute('aria-expanded')).toBe('false');
    // NEGATIVE CONTROL: no down chevron sits at the right end of the row.
    expect(row.lastElementChild?.querySelector('svg')).toBeNull();
    fireEvent.click(row);
    await waitFor(() => expect(row.getAttribute('aria-expanded')).toBe('true'));
    expect(mark.querySelector('svg')!.getAttribute('class')).toContain('rotate-90');
  });

  it('leads the closed row of follow-up queries', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={{
            ...inv,
            timeline: [
              { id: 'q1', group: 'Tool calls', title: 'Event search: 1 events', time: '00:01', detail: 'a' },
              { id: 'q2', group: 'Tool calls', title: 'Event search: 2 events', time: '00:02', detail: 'b' },
              { id: 'q3', group: 'Tool calls', title: 'Event search: 3 events', time: '00:03', detail: 'c' },
              { id: 'q4', group: 'Tool calls', title: 'Event search: 4 events', time: '00:04', detail: 'd' },
            ],
          } as unknown as Inv}
          layout="page"
        />
      </MemoryRouter>,
    );
    const rows = screen.queryAllByTestId('timeline-queries');
    // A scan of no row proves nothing.
    expect(rows).toHaveLength(1);
    for (const row of rows) {
      expect(row.firstElementChild?.getAttribute('data-testid')).toBe('timeline-fold-mark');
      expect(row.lastElementChild?.querySelector('svg')).toBeNull();
    }
  });
});
