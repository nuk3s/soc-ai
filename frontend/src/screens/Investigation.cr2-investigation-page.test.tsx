// The investigation page of plan 1.7.0-rc2: readable cited records and the
// reputation line (P-10), the folds at the load (P-14), and the names (P-09).
// Every time is an offset from now.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { EventTimelineEntry, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { forgetFolds } from '../lib/visitFolds';
import { Investigation, REPUTATION_UNCHECKED } from './Investigation';

const BASE = Math.floor((Date.now() - 86_400_000) / 1000) * 1000;
const iso = (ms: number) => new Date(ms).toISOString();
const utc = (ms: number) => `${iso(ms).slice(0, 19).replace('T', ' ')} UTC`;

const HTTP: EventTimelineEntry = {
  id: 'docHttp0000000000001',
  at: iso(BASE),
  end: null,
  dataset: 'zeek.http',
  source: '192.0.2.10:51000',
  destination: '198.51.100.20:80',
  host: null,
  label: 'POST /submit, status 200',
  cited: true,
  citedAs: ['docHttp0000000000001'],
  findings: [],
  wave: 1,
};
const ALERT: EventTimelineEntry = {
  ...HTTP,
  id: 'docAlert000000000001',
  at: iso(BASE + 60_000),
  dataset: 'suricata.alert',
  label: 'ET EXPLOIT Example upload attempt',
  citedAs: ['docAlert000000000001'],
};

const timeline = (entries: EventTimelineEntry[], over = {}): Inv['eventTimeline'] => ({
  basis: 'alert',
  gapMinutes: 30,
  untimed: 0,
  omitted: 0,
  entries,
  waves: [{ n: 1, start: entries[0].at, end: entries[entries.length - 1].at, documents: entries.length, sources: [], destinations: [] }],
  ...over,
});
const cite = (target: string, resolved: boolean | null = true) => ({ text: target, kind: 'id', target, resolved });

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET EXPLOIT Example upload attempt',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.20',
    verdict: 'true_positive',
    conf: 0.8,
    rationale: 'The upload ran.',
    summary: [{ t: 'text', v: 'The upload ran.' }],
    status: 'complete',
    elapsedLabel: '2m 0s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    citations: [cite(HTTP.id), cite(ALERT.id)],
    eventTimeline: timeline([HTTP, ALERT]),
    ...over,
  }) as unknown as Inv;

const tree = (over: Partial<Inv> = {}, layout: 'page' | 'drawer' = 'page') => (
  <MemoryRouter>
    <Investigation inv={inv(over)} layout={layout} />
  </MemoryRouter>
);

beforeEach(forgetFolds);

describe('the cited records', () => {
  it.each(['page', 'drawer'] as const)('are one readable line each on the %s', (layout) => {
    render(tree({}, layout));
    const lines = within(screen.getByTestId('cited-evidence')).getAllByTestId('cited-line');
    expect(lines.map((l) => l.textContent)).toEqual([
      `${utc(BASE)}, HTTP, 192.0.2.10:51000 to 198.51.100.20:80, POST /submit, status 200`,
      `${utc(BASE + 60_000)}, Suricata alert, 192.0.2.10:51000 to 198.51.100.20:80, ET EXPLOIT Example upload attempt`,
    ]);
  });

  it('join an entry on the citation by a Zeek uid', () => {
    const uid = 'CAbcdefgh1234567ab';
    render(tree({ citations: [cite(uid)] as never, eventTimeline: timeline([{ ...HTTP, citedAs: [uid] }, ALERT]) }));
    const box = screen.getByTestId('cited-evidence');
    expect(within(box).getAllByTestId('cited-line')).toHaveLength(1);
    expect(box).toHaveTextContent('POST /submit');
    expect(box).not.toHaveTextContent(uid);
  });

  it('keep the chip of an id with no entry, and of an id that the check did not find', () => {
    const bare = 'docBare0000000000001';
    render(tree({ citations: [cite(HTTP.id), cite(bare), cite(ALERT.id, false)] as never }));
    const box = screen.getByTestId('cited-evidence');
    expect(within(box).getAllByTestId('cited-line')).toHaveLength(1);
    expect(within(box).getByRole('button', { name: bare })).toBeInTheDocument();
    expect(within(screen.getByTestId('unresolved-citations')).getByRole('button', { name: ALERT.id })).toBeInTheDocument();
  });
});

describe('the reputation of the addresses', () => {
  it.each(['page', 'drawer'] as const)('states on the %s that no feed was loaded, also with no citation', (layout) => {
    render(tree({ reputationUnchecked: true, citations: [], eventTimeline: null }, layout));
    expect(screen.getByTestId('reputation-unchecked')).toHaveTextContent(REPUTATION_UNCHECKED);
  });

  it('says nothing when a feed was loaded, or when an older server states nothing', () => {
    const { rerender } = render(tree({ reputationUnchecked: false }));
    expect(screen.queryByTestId('reputation-unchecked')).toBeNull();
    rerender(tree());
    expect(screen.queryByTestId('reputation-unchecked')).toBeNull();
  });
});

describe('the folds at the load', () => {
  const RECORD: Partial<Inv> = {
    timeline: [{ id: 's1', group: 'Decision', title: 'Verdict: true positive', detail: '', time: '' }],
    alert: { id: 'es-1', rule: 'ET EXPLOIT Example upload attempt', src: '192.0.2.10:51000', dst: '198.51.100.20:80', count: 1 } as Inv['alert'],
    meta: { model: 'model-1', oracle: '', ranBy: 'analyst', ranAt: iso(BASE), eventAt: iso(BASE), toolCalls: 1, pivots: 0 } as Inv['meta'],
  };
  const fold = (name: string) => screen.getByRole('button', { name });
  const state = (name: string) => fold(name).getAttribute('aria-expanded');

  it('closes the record parts, and keeps the event timeline open', () => {
    render(tree(RECORD));
    expect(['Investigation', 'Alert details', 'Investigation timeline'].map(state)).toEqual(['false', 'false', 'false']);
    expect(state('Event timeline')).toBe('true');
    // The closed heads keep the rule and the model.
    expect(screen.getByText(/model-1/)).toBeInTheDocument();
  });

  it('closes the alert details and the timeline in the drawer', () => {
    render(tree(RECORD, 'drawer'));
    expect(['Alert details', 'Investigation timeline'].map(state)).toEqual(['false', 'false']);
  });

  it('keeps the timeline of an investigation in progress open, also when it ends on the page', () => {
    const { rerender } = render(tree({ ...RECORD, status: 'investigating' }));
    expect(state('Investigation timeline')).toBe('true');
    rerender(tree(RECORD));
    expect(state('Investigation timeline')).toBe('true');
  });

  it('keeps an opened fold open after a new read, another investigation and a return', () => {
    const { rerender, unmount } = render(tree(RECORD));
    for (const name of ['Investigation', 'Alert details', 'Investigation timeline']) fireEvent.click(fold(name));
    rerender(tree({ ...RECORD, conf: 0.7 }));
    expect(['Investigation', 'Alert details', 'Investigation timeline'].map(state)).toEqual(['true', 'true', 'true']);
    // NEGATIVE CONTROL: the choice belongs to the one investigation.
    rerender(tree({ ...RECORD, id: 'INV-2' }));
    expect(['Investigation', 'Alert details', 'Investigation timeline'].map(state)).toEqual(['false', 'false', 'false']);
    unmount();
    render(tree(RECORD));
    expect(['Investigation', 'Alert details', 'Investigation timeline'].map(state)).toEqual(['true', 'true', 'true']);
  });
});

describe('the person who set the verdict', () => {
  // The store writes the time with no zone, in UTC.
  const set = (via: 'manual' | 'chat') =>
    ({
      resolution: { original_verdict: 'needs_more_info', resolved_via: via, resolved_by: 'morgan', resolved_at: iso(BASE).slice(0, 19) },
    }) as Partial<Inv>;

  it.each([
    ['manual', 'set the verdict to true positive.'],
    ['chat', 'set the verdict to true positive in chat.'],
  ] as const)('has a name and a time for a verdict of the origin %s', (via, words) => {
    render(tree(set(via)));
    const receipt = screen.getByTestId('override-receipt');
    expect(receipt).toHaveTextContent('morgan');
    expect(receipt).toHaveTextContent(words);
    expect(receipt).toHaveTextContent('The verdict before was needs more info.');
    expect(receipt).toHaveTextContent(utc(BASE).slice(0, 16));
  });

  it('NEGATIVE CONTROL: a verdict of soc-ai has no receipt', () => {
    render(tree());
    expect(screen.queryByTestId('override-receipt')).toBeNull();
  });
});

describe('an event timeline of one event', () => {
  const one = (entry: Partial<EventTimelineEntry> = {}, over = {}): Partial<Inv> => ({
    citations: [cite(HTTP.id)] as never,
    eventTimeline: timeline([{ ...HTTP, ...entry }], over),
  });

  it.each(['page', 'drawer'] as const)('is left out on the %s when the cited line states the same', (layout) => {
    render(tree(one(), layout));
    expect(screen.getByTestId('cited-line')).toBeInTheDocument();
    expect(screen.queryByText('Event timeline')).toBeNull();
  });

  it('shows when the event lasted, and when a cited event has no time', () => {
    const { unmount } = render(tree(one({ end: iso(BASE + 3_000_000) })));
    expect(screen.getByText('Event timeline')).toBeInTheDocument();
    expect(screen.getByText(/lasted/)).toBeInTheDocument();
    unmount();
    render(tree(one({}, { untimed: 1 })));
    expect(screen.getByText('Event timeline')).toBeInTheDocument();
  });

  it('shows when no line states the event', () => {
    render(tree({ ...one(), citations: [cite(HTTP.id, false)] as never }));
    expect(screen.queryByTestId('cited-line')).toBeNull();
    expect(screen.getByText('Event timeline')).toBeInTheDocument();
  });
});
