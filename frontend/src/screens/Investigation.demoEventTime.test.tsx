// The event time of an investigation that works (demo check of 1.6.3, F4). The
// server knows the time of the event when the investigation ends, and sends the
// start time until then. The demo with copies shows no event time in its place.
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { Investigation } from './Investigation';

const START = '2026-01-02T20:18:00+00:00';
// What the server sends for a new row: the same moment from a clock with fractions.
const PLACEHOLDER = '2026-01-02T20:18:00.119306+00:00';
const EVENT = '2026-01-02T19:19:00+00:00';

const show = (status: Inv['status'], eventAt: string, layout: 'drawer' | 'page' = 'drawer') =>
  render(
    <MemoryRouter>
      <Investigation
        inv={
          {
            id: 'INV-1',
            groupId: 'ev-1',
            name: 'Rule',
            kind: 'suricata',
            host: '192.0.2.1',
            ip: '—',
            verdict: status === 'complete' ? 'true_positive' : 'untriaged',
            conf: 0,
            rationale: '',
            summary: [],
            status,
            elapsedLabel: '0m 40s',
            elapsedSec: 40,
            actions: [],
            timeline: [],
            nodes: [],
            edges: [],
            seedChat: [],
            meta: { model: 'm', ranBy: 'analyst', ranAt: START, eventAt, toolCalls: 0, pivots: 0 },
          } as unknown as Inv
        }
        layout={layout}
      />
    </MemoryRouter>,
  ).container.textContent ?? '';

const withCopies = () => setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });

afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
});

describe('the event time while the investigation works', () => {
  it.each([START, PLACEHOLDER, '2026-01-02T20:17:59.990000+00:00'])('does not show the start time %s as the event time with copies', (at) => {
    withCopies();
    const text = show('investigating', at);
    expect(text).toContain('Investigation of a Suricata alert · investigating for');
    expect(text).not.toContain('· event ');
  });

  it('has no row in the panel of the page with copies', () => {
    withCopies();
    show('investigating', PLACEHOLDER, 'page');
    expect(screen.queryByText('event time')).toBeNull();
    expect(screen.getByText('ran at')).toBeInTheDocument();
  });

  it('shows an event time that is not the start time', () => {
    withCopies();
    expect(show('investigating', EVENT)).toContain('event 2026-01-02 19:19 UTC');
  });

  it('shows the event time after the verdict', () => {
    withCopies();
    expect(show('complete', EVENT)).toContain('event 2026-01-02 19:19 UTC');
    cleanup();
    // An event at the start time is true when the investigation is complete.
    expect(show('complete', START)).toContain('event 2026-01-02 20:18 UTC');
  });

  it('changes nothing outside the demo with copies', () => {
    expect(show('investigating', PLACEHOLDER)).toContain('event 2026-01-02 20:18 UTC');
    cleanup();
    show('investigating', START, 'page');
    expect(screen.getByText('event time')).toBeInTheDocument();
  });
});
