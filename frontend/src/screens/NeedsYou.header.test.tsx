// The top of the home page (panel of 1.6.2, O3).
//
// A strip of three boxes stated the alerts of the last 24 hours, their verdicts
// and the system state above the queue. Its counts and the counts of the queue
// come from two sets, so they never agreed, and 6 of 14 testers skipped it. The
// page now holds one line, and only when a dependency is down or when soc-ai
// does not answer.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouItems: vi.fn(),
  getNeedsYouCount: vi.fn(),
  getAlerts: vi.fn(),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
  getGridGaps: vi.fn(),
  getRuleDecisions: vi.fn().mockResolvedValue({ standing: [], leftOpen: [] }),
}));

import {
  getAlerts,
  getGridGaps,
  getHealth,
  getNeedsYouCount,
  getNeedsYouItems,
  getPreflight,
  type NeedsYouCount,
  type NeedsYouItem,
} from '../lib/api';
import { HEALTH_POLL_MS, HEALTH_RETRY_MS, HEALTH_TROUBLE_POLL_MS } from '../lib/systemState';
import type { GridGaps } from '../lib/types';
import { NeedsYou } from './NeedsYou';

const UP = { ok: true, detail: 'ok' };
const OK = { es: UP, llm: UP, so: UP, pcap: null };
const DOWN = { ok: false, detail: 'connection refused' };

const INV = {
  type: 'investigation',
  id: 'inv-1',
  title: 'ET SCAN probe',
  detail: 'The verdict needs more info.',
  since: '2026-12-01T00:00:00Z',
  href: '/investigation/inv-1',
  verdict: 'needs_more_info',
  eventAt: '2026-12-01T00:00:00Z',
  why: 'The verdict needs more info.',
  action: { label: 'Decide on the verdict', writes: 'Nothing.' },
  part: 'threat',
  ageGroup: 'older',
} as NeedsYouItem;

const COUNT = {
  leads_needing_decision: 0,
  campaigns: 0,
  unread_shadow_hits: 0,
  untriaged_groups: 0,
  needs_more_info: 1,
  pending_actions: 0,
  investigations_waiting: 1,
  rules_waiting: 0,
  decisions: 1,
  threat_decisions: 1,
  housekeeping_decisions: 0,
  review: 0,
  total: 1,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
} as NeedsYouCount;

const checks = (failing: number, warned: number) =>
  ({ status: failing > 0 ? 'red' : 'green', failing, warned, checked_at: '2026-12-01T00:00:00+00:00' }) as never;

async function mount() {
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <NeedsYou />
    </MemoryRouter>,
  );
  await screen.findAllByTestId('needs-you-item');
  await waitFor(() => expect(getHealth).toHaveBeenCalled());
  await waitFor(() => expect(getPreflight).toHaveBeenCalled());
  await act(async () => {});
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouItems).mockReset().mockResolvedValue({ items: [INV], total: 1, unknown: [] });
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getAlerts).mockReset().mockResolvedValue({ groups: [], truncated: false, other_docs: 0 });
  vi.mocked(getHealth).mockReset().mockResolvedValue(OK as never);
  vi.mocked(getPreflight).mockReset().mockResolvedValue(checks(0, 0));
  vi.mocked(getGridGaps).mockReset().mockResolvedValue({ gaps: [] } as unknown as GridGaps);
});
afterEach(() => vi.useRealTimers());

describe('the glossary of the home page', () => {
  // Panel of 1.6.2, U4: a glossary existed, and no word of the page led to it.
  it('opens the glossary from the header, beside the chart', async () => {
    await mount();
    expect(screen.getByRole('link', { name: 'How this flows' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'What the words mean' }));
    expect(await screen.findByRole('dialog', { name: 'Glossary' })).toBeTruthy();
  });
});

describe('the top of the home page', () => {
  it('holds the sentence of the queue, and no strip of the last 24 hours', async () => {
    await mount();
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
    expect(screen.queryByTestId('situation-strip')).toBeNull();
    expect(document.body).not.toHaveTextContent('last 24 hours');
    // The page states no count of the Alerts list, so it does not read it.
    expect(getAlerts).not.toHaveBeenCalled();
  });

  it('names the dependency that is down, with a red mark and the link to Status', async () => {
    vi.mocked(getHealth).mockResolvedValue({ ...OK, es: DOWN } as never);
    vi.mocked(getPreflight).mockResolvedValue(checks(1, 6));
    await mount();
    const line = await screen.findByTestId('needs-you-fault');
    // The setup checks are no fault of now: the line leaves them to Status.
    expect(within(line).getByTestId('needs-you-fault-sentence').textContent).toBe('Elasticsearch is not reachable.');
    expect(within(line).getByTestId('needs-you-fault-mark').getAttribute('class')).toContain('text-danger');
    expect(within(line).getByRole('link', { name: 'Open Status' })).toHaveAttribute('href', '/operate');
  });

  it('states an unreachable grid one time, and keeps the gap of a grid that is slow', async () => {
    const gap = { id: 1, source: 'probe', plane: null, started_at: '2026-10-15T13:36:00Z', ended_at: null, open: true, duration_s: 600, detail: '' };
    vi.mocked(getGridGaps).mockResolvedValue({ gaps: [gap] } as unknown as GridGaps);
    vi.mocked(getHealth).mockResolvedValue({ ...OK, es: DOWN } as never);
    await mount();
    await screen.findByTestId('needs-you-fault');
    await waitFor(() => expect(screen.queryByTestId('grid-gap')).toBeNull());
    cleanup();
    // NEGATIVE CONTROL: no fault line names a grid that answers late.
    vi.mocked(getHealth).mockResolvedValue({ ...OK, es: { ok: false, detail: 'late', kind: 'slow' } } as never);
    await mount();
    expect(await screen.findByTestId('grid-gap')).toHaveTextContent('The grid is unreadable since');
  });

  it('names each dependency that is down, and leaves a degraded one to Status', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...OK,
      es: { ok: false, detail: 'late', kind: 'slow' },
      llm: DOWN,
      so: DOWN,
    } as never);
    await mount();
    expect((await screen.findByTestId('needs-you-fault-sentence')).textContent).toBe(
      'The model gateway is not reachable. Security Onion is not reachable.',
    );
    expect(screen.getByTestId('needs-you-fault-mark').getAttribute('class')).toContain('text-danger');
  });

  // One outage read as one fact twice (visual dogfood 2026-12-25, NY-25).
  it('states one sentence when Elasticsearch and Security Onion are both not reachable', async () => {
    vi.mocked(getHealth).mockResolvedValue({ ...OK, es: DOWN, so: DOWN } as never);
    await mount();
    const both = 'Elasticsearch and Security Onion are not reachable. soc-ai cannot read alerts or write to Security Onion.';
    expect((await screen.findByTestId('needs-you-fault-sentence')).textContent).toBe(both);
    cleanup();
    // Another fault keeps its own sentence.
    vi.mocked(getHealth).mockResolvedValue({ es: DOWN, llm: DOWN, so: DOWN, pcap: null } as never);
    await mount();
    expect((await screen.findByTestId('needs-you-fault-sentence')).textContent).toBe(`${both} The model gateway is not reachable.`);
  });

  // Walk 2026-12-12, state C: a failing audit trail showed in amber beside a
  // red health pill. The mark has the colours of the pill.
  it('states what a failing audit trail stops, in red', async () => {
    vi.mocked(getHealth).mockResolvedValue({
      ...OK,
      audit: { ok: false, detail: 'The grid has no free shard.', kind: 'failing' },
    } as never);
    await mount();
    expect(await screen.findByTestId('needs-you-fault-sentence')).toHaveTextContent(
      'soc-ai cannot write the audit trail. Each acknowledge, escalation and comment stops until an audit write succeeds.',
    );
    expect(screen.getByTestId('needs-you-fault-mark').getAttribute('class')).toContain('text-danger');
  });

  // The line is for a dependency that is down. The health pill and Status hold
  // a degraded one: 'recovered' stands for an hour after the fault ended.
  it.each([
    ['es', 'slow'],
    ['es', 'partial'],
    ['llm', 'overloaded'],
    ['so', 'writes_paused'],
    ['audit', 'fallback'],
    ['audit', 'recovered'],
  ])('NEGATIVE CONTROL: a degraded dependency shows no line (%s, %s)', async (leg, kind) => {
    vi.mocked(getHealth).mockResolvedValue({ ...OK, [leg]: { ok: false, detail: 'late', kind } } as never);
    await mount();
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
  });

  // The last good answer stays in the state while soc-ai does not answer, so
  // the list of the dependencies alone shows a healthy system.
  it('shows the line when soc-ai stops answering after a healthy read, and drops it on the next answer', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    await mount();
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
    vi.mocked(getHealth).mockRejectedValue(new Error('no answer'));
    await act(() => vi.advanceTimersByTimeAsync(HEALTH_POLL_MS + HEALTH_RETRY_MS));
    const line = screen.getByTestId('needs-you-fault');
    expect(within(line).getByTestId('needs-you-fault-sentence').textContent).toBe(
      'The console could not read the system state.',
    );
    expect(within(line).getByTestId('needs-you-fault-mark').getAttribute('class')).toContain('text-danger');
    expect(within(line).getByRole('link', { name: 'Open Status' })).toBeInTheDocument();
    vi.mocked(getHealth).mockResolvedValue(OK as never);
    await act(() => vi.advanceTimersByTimeAsync(HEALTH_TROUBLE_POLL_MS));
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
  });

  it('NEGATIVE CONTROL: a healthy system shows no line', async () => {
    await mount();
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
    expect(screen.queryByRole('link', { name: 'Open Status' })).toBeNull();
  });

  it('NEGATIVE CONTROL: setup checks that fail or warn show no line', async () => {
    vi.mocked(getPreflight).mockResolvedValue(checks(1, 6));
    await mount();
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
  });

  it('NEGATIVE CONTROL: a health read with no answer yet shows no line', async () => {
    vi.mocked(getHealth).mockReturnValue(new Promise(() => {}));
    await mount();
    expect(screen.queryByTestId('needs-you-fault')).toBeNull();
  });

  // The line of a gap ended "Counts of the last 24 hours are incomplete."
  // With no strip the page states no such count.
  it('names the alert counts in the line of a grid gap', async () => {
    vi.mocked(getGridGaps).mockResolvedValue({
      gaps: [
        {
          id: 1,
          started_at: '2026-12-01T00:00:00Z',
          ended_at: '2026-12-01T02:00:00Z',
          open: false,
          duration_s: 7_200,
          source: 'probe',
          plane: null,
          detail: '',
        },
      ],
    } as unknown as GridGaps);
    await mount();
    const gap = await screen.findByTestId('grid-gap');
    expect(gap.textContent).toContain('(2 h). The alert counts of that time can be incomplete.');
    expect(gap).not.toHaveTextContent('last 24 hours');
  });
});
