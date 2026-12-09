// Notes and controls that must hold in every state of the investigation
// (review 2026-12-06).
//
// triage-r2: a stuck investigation lost its Cancel. The only cancel was in
// the running block, and a stuck investigation renders the failed card.
// triage-r3: the note of an analyst verdict on another investigation sat
// inside the answer only, so a failed investigation said nothing of it.
// triage-w3: a superseded record showed its needs more info verdict as an
// amber chip under "Nothing waits on you", and the analyst verdict of the
// newer investigation twice.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation } from './Investigation';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-B',
    groupId: 'ev-1',
    name: 'SSH scan',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '—',
    verdict: 'needs_more_info',
    conf: 0.5,
    rationale: 'The model needs the auth log.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const standing = (investigationId: string): Partial<Inv> => ({
  standingAnalystVerdict: {
    investigationId,
    verdict: 'false_positive',
    by: 'alice',
    via: 'manual',
    at: '2026-12-06T10:16:55Z',
  },
});

const mount = (i: Inv, extra: { onCancelRun?: () => void } = {}) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="drawer" {...extra} />
    </MemoryRouter>,
  );

describe('a stuck investigation keeps its cancel (triage-r2)', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('offers Cancel on the stuck card, and the press calls the handler', () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const onCancelRun = vi.fn();
    mount(inv({ status: 'investigating', verdict: 'untriaged' }), { onCancelRun });
    // Five minutes with no new step: the page calls the investigation stuck.
    act(() => {
      vi.advanceTimersByTime(5 * 60_000 + 1);
    });
    vi.useRealTimers();
    expect(screen.getByText('This investigation seems stuck')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel the investigation' }));
    expect(onCancelRun).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: a failed investigation that ended offers no cancel', () => {
    mount(inv({ status: 'error', verdict: 'untriaged' }), { onCancelRun: vi.fn() });
    expect(screen.getByTestId('failed-run-card')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Cancel the investigation' })).toBeNull();
  });
});

describe('the analyst verdict on another investigation shows in every state (triage-r3)', () => {
  it('shows on a failed investigation', () => {
    mount(inv({ status: 'error', verdict: 'untriaged', ...standing('INV-A') }));
    expect(screen.getByTestId('failed-run-card')).toBeTruthy();
    expect(screen.getAllByTestId('standing-analyst-verdict')).toHaveLength(1);
  });

  it('shows once on a complete investigation', () => {
    mount(inv({ ...standing('INV-A') }));
    expect(screen.getAllByTestId('standing-analyst-verdict')).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: no note when the verdict of the analyst is on this investigation', () => {
    mount(inv({ status: 'error', verdict: 'untriaged', ...standing('INV-B') }));
    expect(screen.queryByTestId('standing-analyst-verdict')).toBeNull();
  });
});

describe('a superseded record (triage-w3)', () => {
  const superseded = (over: Partial<Inv> = {}) =>
    inv({
      supersededBy: 'INV-NEW',
      supersededRun: { id: 'INV-NEW', status: 'complete', verdict: 'false_positive', conf: 1 },
      ...over,
    });

  it('shows its verdict as a grey earlier verdict, and no amber chip', () => {
    mount(superseded());
    const chip = screen.getByTestId('earlier-verdict');
    expect(chip.textContent).toBe('Earlier verdict: needs more info');
    expect(chip.getAttribute('data-tone')).toBe('neutral');
    expect(document.querySelector('[data-testid="investigation-answer"] [data-tone="waits"]')).toBeNull();
  });

  it('states the analyst verdict of the newer investigation once, in the banner', () => {
    mount(superseded(standing('INV-NEW')));
    expect(screen.getByTestId('superseded-banner')).toBeTruthy();
    expect(screen.queryByTestId('standing-analyst-verdict')).toBeNull();
  });

  it('NEGATIVE CONTROL: an analyst verdict on a third investigation still shows', () => {
    mount(superseded(standing('INV-OTHER')));
    expect(screen.getByTestId('standing-analyst-verdict')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: the newest investigation keeps its amber chip', () => {
    mount(inv());
    expect(screen.queryByTestId('earlier-verdict')).toBeNull();
    expect(document.querySelector('[data-testid="investigation-answer"] [data-verdict="needs_more_info"]')?.getAttribute('data-tone')).toBe('waits');
  });
});
