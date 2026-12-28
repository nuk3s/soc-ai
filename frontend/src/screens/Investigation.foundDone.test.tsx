// A press can find its work done: a colleague acknowledged the alert, or the
// alert is on a case. The server answers `executed` and writes nothing. The
// card named the person of the session for the write of the colleague (NY-06).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ACK_THIS_ALERT } from '../components/ActionCard';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const executeAction = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst-1' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  executeAction: (...a: unknown[]) => executeAction(...a),
}));

import { Investigation } from './Investigation';

const ACKED = 'This alert is already acknowledged in Security Onion.';
const ON_CASE = 'This alert is already on Security Onion case case-1. soc-ai opened no second case.';
const ack: RecommendedAction = { id: 'a0', title: 'Acknowledge the alerts', tag: 'ack', rationale: 'Close them.' };
const escalate: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const AT = '2026-11-22T20:50:00Z';

const inv = (actions: RecommendedAction[]): Inv =>
  ({
    id: 'INV-1', groupId: 'ev-1', name: 'Rule', kind: 'suricata', host: '192.0.2.1', ip: '198.51.100.7',
    verdict: 'true_positive', conf: 0.9, rationale: 'An exploit.', summary: [{ t: 'text', v: 'An exploit.' }],
    status: 'complete', elapsedLabel: '1m', actions, timeline: [], nodes: [], edges: [], seedChat: [],
  }) as Inv;

const server = { stored: ack as RecommendedAction, reads: 0 };

function Page({ first }: { first: RecommendedAction }) {
  const [shown, setShown] = useState(() => inv([first]));
  return (
    <MemoryRouter>
      <Investigation
        inv={shown}
        layout="page"
        onVerdictApplied={() => {
          server.reads += 1;
          setShown(inv([server.stored]));
        }}
      />
    </MemoryRouter>
  );
}

const card = () => screen.getByTestId('action-card-0');

async function press(first: RecommendedAction, name: string, answer: object) {
  executeAction.mockResolvedValue({ status: 'executed', title: first.title, error: null, ...answer });
  render(<Page first={first} />);
  await act(async () => {});
  const button = (label: string | RegExp) => within(card()).getByRole('button', { name: label });
  if (first.tag === 'escalate') fireEvent.click(button(/Escalate to case/));
  await waitFor(() => expect(button(name)).toBeEnabled());
  await act(async () => { fireEvent.click(button(name)); });
  await waitFor(() => expect(within(card()).getByTestId('action-result')).toBeInTheDocument());
}

beforeEach(() => {
  executeAction.mockReset();
  server.reads = 0;
});

describe('a press that finds its work done', () => {
  it('names the colleague of the stored acknowledge', async () => {
    server.stored = { ...ack, applied: true, appliedBy: 'analyst-2', appliedAt: AT };
    await press(ack, ACK_THIS_ALERT, { detail: ACKED, count: 0, covered: 'alert' });
    expect(server.reads).toBe(1);
    expect(within(card()).getByTestId('action-record')).toHaveTextContent(
      'analyst-2 executed this action.2026-11-22 20:50 UTC',
    );
    expect(card()).toHaveTextContent(ACKED);
    expect(card()).not.toHaveTextContent('analyst-1');
  });

  it.each([
    ['the read shows no record', ack],
    ['the record is of this press', { ...ack, applied: true, appliedBy: 'analyst-1', appliedAt: AT, appliedNote: 'Already acknowledged' }],
  ])('names nobody for an acknowledge when %s', async (_what, stored) => {
    server.stored = stored;
    await press(ack, ACK_THIS_ALERT, { detail: ACKED, count: 0, covered: 'alert' });
    expect(card()).toHaveTextContent(ACKED);
    expect(card()).not.toHaveTextContent(/executed this action|analyst-/);
  });

  // An older server sends no count for the escalate.
  it.each([0, null])('names nobody for an escalate of an alert on a case, count %s', async (count) => {
    server.stored = {
      ...escalate, applied: true, appliedBy: 'analyst-1', appliedAt: AT,
      appliedNote: 'Already on a case', appliedDetail: ON_CASE,
    };
    await press(escalate, 'Open the case', { detail: ON_CASE, count });
    expect(card()).toHaveTextContent('This alert is already on Security Onion case case-1.');
    expect(card()).not.toHaveTextContent(/executed this action|analyst-/);
  });

  it('NEGATIVE CONTROL: names the person of the session for a press that wrote', async () => {
    await press(ack, ACK_THIS_ALERT, { detail: 'Alert acknowledged in Security Onion.', count: 1, covered: 'alert' });
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst-1 executed this action.');
    expect(server.reads).toBe(0);
  });
});
