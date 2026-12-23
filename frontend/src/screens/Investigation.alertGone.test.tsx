// Range finding ACK2-1, page part. Branch w2/acks blocks the acknowledge of
// an alert that the grid no longer holds with the action rule alert_gone,
// and states the block in blockedReason. The page needs no line of its own:
// the card reads blockedReason as for every other rule. This test holds it.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { Investigation } from './Investigation';

// The sentence of action_rules.ALERT_GONE on branch w2/acks.
const GONE = 'The grid no longer holds this alert. soc-ai cannot acknowledge it.';

const ack = (over: Partial<RecommendedAction> = {}): RecommendedAction => ({
  id: 'a0',
  title: 'Acknowledge the alert',
  tag: 'ack',
  rationale: 'A scanner on the internal network.',
  ...over,
});

const inv = (actions: RecommendedAction[]): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET SCAN Nmap',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'false_positive',
    conf: 0.9,
    rationale: 'r',
    summary: [{ t: 'text', v: 'evidence' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

const page = (i: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" />
    </MemoryRouter>,
  );

describe('the acknowledge of an alert that the grid no longer holds', () => {
  it('states the block, offers no acknowledge and counts no wait', () => {
    page(inv([ack({ blockedReason: GONE, blockedCode: 'alert_gone' })]));
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
    fireEvent.click(within(screen.getByTestId('locked-actions-fold')).getByRole('button'));
    expect(screen.getByTestId('action-blocked').textContent).toBe(GONE);
    const writes = screen.queryAllByRole('button', { name: /^Acknowledge this alert/ });
    expect(writes.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
  });

  it('NEGATIVE CONTROL: an acknowledge with no block waits and offers the write', () => {
    page(inv([ack()]));
    expect(screen.getByTestId('actions-head').textContent).not.toBe('Nothing waits on you.');
    expect(screen.queryByTestId('action-blocked')).toBeNull();
    expect(screen.getByRole('button', { name: /^Acknowledge this alert/ })).toBeEnabled();
  });
});
