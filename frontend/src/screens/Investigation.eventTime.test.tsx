// The event time and the type of an investigation that works (demo check of
// 1.6.3, F4, and panel review of 1.6.2, L1). The server sends an empty event time
// until it holds the alert. The type is then the default "suricata" of the store,
// so the page states no event time and names no detector.
import { cleanup, screen } from '@testing-library/react';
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

import { renderOpen as render } from '../test/openFolds';
import { Investigation } from './Investigation';

const START = '2026-01-02T20:18:00+00:00';
const EVENT = '2026-01-02T19:19:00+00:00';

const show = (
  status: Inv['status'],
  eventAt: string | undefined,
  layout: 'drawer' | 'page' = 'drawer',
  kind: Inv['kind'] = 'suricata',
) =>
  render(
    <MemoryRouter>
      <Investigation
        inv={
          {
            id: 'INV-1',
            groupId: 'ev-1',
            name: 'Rule',
            kind,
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

describe.each([
  ['with copies', withCopies],
  ['in a deployment', () => {}],
])('the event time while the investigation works, %s', (_name, setUp) => {
  it('is not in the header before the server holds the alert', () => {
    setUp();
    const text = show('investigating', '');
    expect(screen.getByTestId('investigation-meta').textContent).toBe('Investigation of an alert · started by analyst');
    expect(text).not.toContain('· event ');
  });

  it('has no row in the panel of the page before the server holds the alert', () => {
    setUp();
    show('investigating', '', 'page');
    expect(screen.queryByText('event time')).toBeNull();
    expect(screen.getByText('started at')).toBeInTheDocument();
  });

  it('is in the header when the server holds the alert', () => {
    setUp();
    const text = show('investigating', EVENT, 'drawer', 'notice');
    expect(text).toContain('Investigation of a Zeek notice · event 2026-01-02 19:19 UTC · started by analyst');
  });

  it('is in the header when the event is at the start time', () => {
    setUp();
    expect(show('investigating', START)).toContain('event 2026-01-02 20:18 UTC');
  });

  it('is in the header after the verdict', () => {
    setUp();
    expect(show('complete', EVENT)).toContain('event 2026-01-02 19:19 UTC');
  });
});

describe('the event time of an investigation that failed', () => {
  it('is not in the header when the server never held the alert', () => {
    const text = show('error', '');
    expect(text).toContain('Investigation of an alert · failed after');
    expect(text).not.toContain('· event ');
  });

  // CONTROL: a type that is not the default of the store is a fact.
  it('keeps the type of a hunt and of a notice with no event time', () => {
    expect(show('error', '', 'drawer', 'hunt')).toContain('Investigation of a hunt');
    cleanup();
    expect(show('error', '', 'drawer', 'notice')).toContain('Investigation of a Zeek notice');
  });

  it('is the start time in an answer with no event time field', () => {
    expect(show('complete', undefined)).toContain('event 2026-01-02 20:18 UTC');
  });
});
