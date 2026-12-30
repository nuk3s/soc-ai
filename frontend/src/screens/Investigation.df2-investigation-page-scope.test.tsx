// Review 1 of the lane: the card "No automatic action" claimed that no alert
// waits while a part of the grid did not answer the count (X-05). The escalate
// of the card made the same claim.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAckGroupScope: vi.fn(),
}));

import { getAckGroupScope, type ActionScope, type EscalateGroupResult } from '../lib/api';
import { READ_INCOMPLETE, escalateManyToast, escalateMessage } from '../lib/groupWriteMessages';
import { Investigation } from './Investigation';

const RULE = 'ET SCAN Example sweep';
const INV = {
  id: 'INV-1',
  groupId: 'ev-1',
  name: RULE,
  kind: 'suricata',
  host: '192.0.2.10',
  ip: '198.51.100.7',
  verdict: 'false_positive',
  conf: 0.8,
  rationale: 'text',
  summary: [{ t: 'text', v: 'text' }],
  status: 'complete',
  elapsedLabel: '5s',
  actions: [],
  timeline: [],
  nodes: [],
  edges: [],
  seedChat: [],
} as unknown as Inv;

const scope = (over: Partial<ActionScope>): ActionScope => ({
  tool: 'ack_alert',
  scope: 'group',
  count: 0,
  hosts: null,
  held: 0,
  rangeLabel: 'the last 24 hours',
  sentence: 'text',
  already: 0,
  recorded: false,
  ...over,
});

async function bar(over: Partial<ActionScope>): Promise<HTMLElement> {
  vi.mocked(getAckGroupScope).mockResolvedValue(scope(over));
  render(
    <MemoryRouter>
      <Investigation inv={INV} layout="page" />
    </MemoryRouter>,
  );
  await waitFor(() => expect(screen.getByTestId('settled-ack').textContent).not.toMatch(/counting/i));
  return screen.getByTestId('settled-bar');
}

beforeEach(() => vi.mocked(getAckGroupScope).mockReset());

it.each([{ count: 0 }, { count: 3 }, { count: 0, already: 2 }])('states an incomplete count with %o', async (over) => {
  const el = await bar({ ...over, read_incomplete: true });
  await waitFor(() => expect(el).toHaveTextContent(READ_INCOMPLETE));
  expect(el).not.toHaveTextContent('Security Onion already holds the alerts');
});

it('names the alerts that soc-ai read when each of them is handled', async () => {
  const el = await bar({ already: 2, read_incomplete: true });
  await waitFor(() => expect(el).toHaveTextContent('Each alert of this rule that soc-ai read is already acknowledged or on a case.'));
});

it('NEGATIVE CONTROL: a whole count keeps its words', async () => {
  const el = await bar({ already: 2 });
  await waitFor(() => expect(el).toHaveTextContent('Security Onion already holds the alerts of this rule as acknowledged or on a case.'));
  expect(el).not.toHaveTextContent(READ_INCOMPLETE);
});

const esc = (o: Partial<EscalateGroupResult>): EscalateGroupResult =>
  ({ escalated: 0, failed: 0, total: 0, capped: false, read_incomplete: true, ...o }) as EscalateGroupResult;

it('an escalate states an incomplete read', () => {
  expect(escalateMessage(esc({}), RULE)).toBe(`soc-ai found no alert of ${RULE} for a case. soc-ai opened no case. ${READ_INCOMPLETE}`);
  // The count of the alerts on a case is no count of the whole group.
  expect(escalateMessage(esc({ already_escalated: 2 }), RULE)).toContain(`2 alerts of ${RULE} are already on a case.`);
  const opened = esc({ escalated: 1, total: 1, cases: [{ id: 'case-1', url: null }] });
  expect(escalateMessage(opened, RULE)).toBe(`soc-ai opened 1 case for ${RULE}: case-1. ${READ_INCOMPLETE}`);
  expect(escalateManyToast([{ name: RULE, result: opened }]).message).toContain(READ_INCOMPLETE);
});

it('NEGATIVE CONTROL: an escalate with a whole read keeps its words', () => {
  expect(escalateMessage(esc({ read_incomplete: false }), RULE)).toBe(`No alert of ${RULE} waits for a case. soc-ai opened no case.`);
  const opened = esc({ read_incomplete: false, escalated: 1, total: 1, cases: [{ id: 'case-1', url: null }] });
  expect(escalateManyToast([{ name: RULE, result: opened }]).message).not.toContain(READ_INCOMPLETE);
});
