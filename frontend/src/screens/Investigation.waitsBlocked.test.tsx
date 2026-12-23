// Range 2026-12-21, R2C-02. Needs you listed a true positive with "Waits for
// 92 days" and the step "Dismiss the recommended action". A rule of a fact
// that can change blocked each write, so no action waited and "Mark as
// handled" did not apply. The page read "Nothing waits on you.", the flow
// strip read "none waits", and the Dismiss sat in the shut fold "Show the
// locked action". The server now sends `waitsNoActionStep` by the rule of
// the row, and the page states that wait.
//
// Outside review 1, F2. On the demo, Needs you listed the Emotet and web
// shell investigations with "Escalate to case", and their pages read
// "Nothing waits on you." over the fold "Show the locked action". The server
// counts a wait of the demo as the deployment it plays (`waits: true`, block
// `demo_mode`), and the page now reads that fact. In both cases the card
// shows the write, off, beside the reason of the block.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';

const anchored: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'Open a case for the root shell reply.',
  blockedReason: 'A promoted lead uses this document as its anchor. The document is not a Security Onion alert.',
  waits: false,
};

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'GPL ATTACK_RESPONSE id check returned root',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.8,
    rationale: 'root shell reply',
    summary: [{ t: 'text', v: 'evidence' }],
    status: 'complete',
    elapsedLabel: '4m 5s',
    actions: [anchored],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    canMarkHandled: false,
    ...over,
  }) as Inv;

const show = (inv: Inv) =>
  render(
    <MemoryRouter>
      <Investigation inv={inv} layout="page" />
    </MemoryRouter>,
  );

describe('a true positive that waits in Needs you with each write blocked', () => {
  it('states the wait, keeps the blocked card open, and names the row step in the strip', () => {
    show(baseInv({ waitsNoActionStep: 'Dismiss the recommended action' }));
    expect(screen.getByTestId('actions-head').textContent).toBe('This true positive waits for a decision.');
    expect(screen.queryByTestId('locked-actions-fold')).toBeNull();
    expect(screen.getByRole('button', { name: /Dismiss/i })).not.toBeDisabled();
    // The blocked write shows, off, with the reason of the block.
    expect(screen.getByRole('button', { name: 'Escalate to case' })).toBeDisabled();
    expect(screen.getByTestId('action-blocked').textContent).toBe(anchored.blockedReason);
    const strip = screen.getByTestId('flow-strip');
    expect(within(strip).getByTestId('flow-step-action').dataset.state).toBe('next');
    expect(within(strip).getByTestId('flow-control-action').textContent).toBe('· Dismiss the recommended action');
  });

  it('keeps the fold and "Nothing waits on you." when the server states no wait', () => {
    // NEGATIVE CONTROL: a run that a campaign holds, or an older server.
    show(baseInv({ waitsNoActionStep: null }));
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
    expect(screen.getByTestId('locked-actions-fold')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Escalate to case' })).toBeNull();
  });

  it('states no wait once the blocked card is dismissed', () => {
    // A stale field after the Dismiss: no open blocked card holds the step.
    show(baseInv({ waitsNoActionStep: 'Dismiss the recommended action', actions: [{ ...anchored, dismissed: true }] }));
    expect(screen.getByTestId('actions-head').textContent).not.toBe('This true positive waits for a decision.');
  });
});

const DEMO_REASON = 'The read-only demo blocks this action. A live deployment runs it.';
const demoEscalate: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'The web shell reached past the target of the test.',
  blockedReason: DEMO_REASON,
  blockedCode: 'demo_mode',
  waits: true,
};

describe('an action that waits while the read-only demo blocks it', () => {
  it('states the wait, keeps the card open, and shows the write off with the demo reason', () => {
    show(baseInv({ name: 'ET WEB_SERVER JSP Webshell Command Execution', actions: [demoEscalate] }));
    expect(screen.getByTestId('actions-head').textContent).toBe('1 action waits for you');
    expect(screen.queryByTestId('locked-actions-fold')).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(DEMO_REASON);
    const write = screen.getByRole('button', { name: 'Escalate to case' });
    expect(write).toBeDisabled();
    expect(write.getAttribute('title')).toBe(DEMO_REASON);
    // The flow strip names the same step.
    const strip = screen.getByTestId('flow-strip');
    expect(within(strip).getByTestId('flow-step-action').dataset.state).toBe('next');
  });

  it('NEGATIVE CONTROL: a blocked action that waits on no one keeps the fold and no write', () => {
    show(baseInv({ actions: [{ ...demoEscalate, waits: false }] }));
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
    expect(screen.getByTestId('locked-actions-fold')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: an older server with no waits keeps a blocked card out of the count', () => {
    const { waits: _unused, ...older } = demoEscalate;
    show(baseInv({ actions: [older] }));
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
  });
});
