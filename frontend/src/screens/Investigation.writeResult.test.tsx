// The result of an escalate shows on the open page (range walk 2026-11-22,
// w5). The card read "Writing to Security Onion" for more than 20 seconds,
// and only a reload showed "Executed ... soc-ai created case <id>". The card
// of each write waited on the answer of its own request, and nothing read
// the stored record.
//
// The page now reads the stored record while a case write waits, and shows
// the record when it lands. The negative controls: no write in flight reads
// nothing, a record that has not landed keeps the card waiting, and a late
// answer does not replace the record.
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const executeAction = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  executeAction: (...a: unknown[]) => executeAction(...a),
}));

// What the page asks each card to show, for each render. The landed record
// gives a late answer and no answer the same end state, so the test of the
// guard reads the renders between them (review 2026-11-22, C12).
const cardRenders = vi.hoisted(() => ({ decisions: [] as (string | undefined)[] }));
vi.mock('../components/ActionCard', async (importOriginal) => {
  const real = await importOriginal<typeof import('../components/ActionCard')>();
  const { createElement } = await import('react');
  return {
    ...real,
    ActionCard: (props: Parameters<typeof real.ActionCard>[0]) => {
      cardRenders.decisions.push(props.decision);
      return createElement(real.ActionCard, props);
    },
  };
});

import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { DEMO_CASE_NOTE } from '../lib/demoWords';
import { ACTION_READ_MS, Investigation } from './Investigation';

const CASE = { id: 'AbCdEfGhIjKlMnOpQrSt', url: 'https://so.example.test/#/case/AbCdEfGhIjKlMnOpQrSt' };
const DETAIL = 'soc-ai created case AbCdEfGhIjKlMnOpQrSt. The alert is attached to it and marked escalated.';
const open: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const stored: RecommendedAction = {
  ...open,
  applied: true,
  appliedBy: 'anonymous',
  appliedAt: '2026-11-22T20:50:00Z',
  appliedDetail: DETAIL,
  case: CASE,
};

const inv = (actions: RecommendedAction[]): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'Rule',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: 'An exploit.',
    summary: [{ t: 'text', v: 'An exploit.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

/** The store of the server, as the parent page reads it. */
const server = { actions: [open] as RecommendedAction[], reads: 0 };

function Page() {
  const [shown, setShown] = useState(() => inv(server.actions));
  return (
    <MemoryRouter>
      <Investigation
        inv={shown}
        layout="page"
        onVerdictApplied={() => {
          server.reads += 1;
          setShown(inv(server.actions));
        }}
      />
    </MemoryRouter>
  );
}

const card = () => screen.getByTestId('action-card-0');
const press = () => {
  fireEvent.click(within(card()).getByRole('button', { name: /Escalate to case/ }));
  fireEvent.click(within(card()).getByRole('button', { name: 'Open the case' }));
};
const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

beforeEach(() => {
  executeAction.mockReset();
  server.actions = [open];
  server.reads = 0;
  vi.useFakeTimers();
});
afterEach(() => {
  setDemoCopy(NO_COPY);
  vi.useRealTimers();
});

describe('the result of a case write on the open page', () => {
  it('shows the stored record while the answer of the write is late', async () => {
    executeAction.mockReturnValue(new Promise(() => {}));
    render(<Page />);
    press();
    expect(card()).toHaveTextContent('Writing to Security Onion');
    // NEGATIVE CONTROL: the record has not landed, and the card keeps waiting.
    await tick(ACTION_READ_MS);
    expect(server.reads).toBe(1);
    expect(card()).toHaveTextContent('Writing to Security Onion');
    // The server stores the receipt. The next read shows it.
    server.actions = [stored];
    await tick(ACTION_READ_MS);
    expect(server.reads).toBe(2);
    expect(card()).not.toHaveTextContent('Writing to Security Onion');
    expect(within(card()).getByTestId('action-record')).toHaveTextContent(
      'anonymous executed this action.2026-11-22 20:50 UTC',
    );
    const result = within(card()).getByTestId('action-result');
    expect(result.textContent).toBe(DETAIL);
    expect(within(result).getByRole('link', { name: CASE.id })).toHaveAttribute('href', CASE.url);
    // The write ended for the page, so the reads stop.
    await tick(ACTION_READ_MS * 4);
    expect(server.reads).toBe(2);
  });

  it('keeps the stored record when the answer of the write comes late', async () => {
    let answer: (v: unknown) => void = () => {};
    executeAction.mockReturnValue(new Promise((resolve) => { answer = resolve; }));
    render(<Page />);
    press();
    server.actions = [stored];
    await tick(ACTION_READ_MS);
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('anonymous executed this action.2026-11-22 20:50 UTC');
    cardRenders.decisions.length = 0;
    await act(async () => {
      answer({ status: 'executed', title: 'Escalate to case', detail: DETAIL });
    });
    // The record keeps its own actor and time. The answer adds no second line.
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('anonymous executed this action.2026-11-22 20:50 UTC');
    expect(within(card()).getAllByTestId('action-result')).toHaveLength(1);
    // The page read the record again, and no render replaced the record with
    // "Executed by analyst" and the time of the answer.
    expect(cardRenders.decisions.length).toBeGreaterThan(0);
    expect(cardRenders.decisions.filter((d) => d !== undefined)).toEqual([]);
  });

  it('keeps the stored record when the request of the write fails late', async () => {
    let fail: (e: unknown) => void = () => {};
    executeAction.mockReturnValue(new Promise((_resolve, reject) => { fail = reject; }));
    render(<Page />);
    press();
    server.actions = [stored];
    await tick(ACTION_READ_MS);
    cardRenders.decisions.length = 0;
    await act(async () => {
      fail(new Error('The request timed out. The change can still complete.'));
    });
    expect(card()).not.toHaveTextContent('The request timed out.');
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('anonymous executed this action.2026-11-22 20:50 UTC');
    expect(cardRenders.decisions.length).toBeGreaterThan(0);
    expect(cardRenders.decisions.filter((d) => d !== undefined)).toEqual([]);
  });

  it('reads the record once when the answer of the write arrives first', async () => {
    executeAction.mockResolvedValue({ status: 'executed', title: 'Escalate to case', detail: DETAIL });
    server.actions = [open];
    render(<Page />);
    server.actions = [stored];
    press();
    await tick(0);
    expect(server.reads).toBe(1);
    // The card shows the stored record, with the case as a link.
    const result = within(card()).getByTestId('action-result');
    expect(within(result).getByRole('link', { name: CASE.id })).toHaveAttribute('href', CASE.url);
    await tick(ACTION_READ_MS * 4);
    expect(server.reads).toBe(1);
  });

  it('states a failed write and reads the record once', async () => {
    executeAction.mockResolvedValue({ status: 'error', title: 'Escalate to case', error: 'Security Onion refused the case.' });
    render(<Page />);
    press();
    await tick(0);
    expect(card()).toHaveTextContent('Security Onion refused the case.');
    expect(within(card()).getByRole('button', { name: /Retry/ })).toBeEnabled();
    expect(server.reads).toBe(1);
  });

  it('NEGATIVE CONTROL: no write in flight reads nothing', async () => {
    render(<Page />);
    await tick(ACTION_READ_MS * 4);
    expect(server.reads).toBe(0);
    // The confirm alone is no write.
    fireEvent.click(within(card()).getByRole('button', { name: /Escalate to case/ }));
    await tick(ACTION_READ_MS * 4);
    expect(server.reads).toBe(0);
    expect(executeAction).not.toHaveBeenCalled();
  });
});

describe('the sample case of the demo with private copies', () => {
  const escalate = async (record: RecommendedAction) => {
    executeAction.mockImplementation(async () => {
      server.actions = [record];
      return { status: 'executed', title: open.title, detail: DETAIL };
    });
    render(<Page />);
    press();
    await tick(1);
  };

  it.each([
    ['the answer of the press', open],
    ['the stored record', stored],
  ])('has its note after an Escalate, beside %s', async (_name, record) => {
    setDemoCopy({ mode: 'open', copy: 'active', endsAt: null });
    await escalate(record);
    expect(card()).toHaveTextContent(DEMO_CASE_NOTE);
  });

  it('NEGATIVE CONTROL: a real deployment has no such note', async () => {
    await escalate(open);
    expect(card()).toHaveTextContent('soc-ai created case');
    expect(card()).not.toHaveTextContent('sample case');
  });
});
