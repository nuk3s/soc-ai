// (1) The RECOMMENDED ACTIONS header must not count an action the system already
//     carried out (auto-ack). A completed FP run with a single applied action
//     used to read "1 pending" while the only card said "✓ Auto-acknowledged".
// (2) Opening chat on a message-less investigation shows a starter hint with
//     suggested questions instead of a blank void.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';
import { WithChat } from '../test/chatHarness';

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET INFO Suspicious Beacon',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'false_positive',
    conf: 0.92,
    rationale: 'benign scanner',
    summary: [{ t: 'text', v: 'benign' }],
    status: 'complete',
    elapsedLabel: '1m 2s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const appliedAction: RecommendedAction = {
  id: 'a1',
  title: 'Acknowledge detection',
  tag: 'ack',
  rationale: 'auto-ack: benign',
  applied: true,
  appliedNote: null,
};

describe('recommended-actions pending count', () => {
  it('excludes an already auto-acked action from the pending count', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ actions: [appliedAction] })} layout="page" />
      </MemoryRouter>,
    );
    // header meta: no count of zero, the plain sentence
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
    expect(screen.queryByText(/1 action waits on you/)).toBeNull();
  });

  // NY5 (macro review 2026-11-17, m14). The server states whether an action
  // waits, by the rule of Needs you. The acknowledge of a false positive
  // stays open and waits for no one.
  it('counts no open acknowledge of a false positive that the server rules out', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ actions: [{ ...appliedAction, applied: false, waits: false }] })}
          layout="page"
        />
      </MemoryRouter>,
    );
    // The acknowledge stays open, so the head names it. "Nothing waits on
    // you." stood above an enabled Acknowledge (review 2026-12-05, triage-f2).
    // The head names the optional step. "No action waits on you." stood
    // above two live buttons (review 2026-12-06, triage-y3).
    expect(screen.getByTestId('actions-head').textContent).toBe(
      'One optional step: acknowledge the alert in Security Onion.',
    );
    expect(screen.queryByText(/No action waits on you/)).toBeNull();
    expect(screen.queryByText('Nothing waits on you.')).toBeNull();
    expect(screen.queryByText(/1 action waits on you/)).toBeNull();
    // The write that waits on no one is no primary.
    // The two Acknowledge buttons of the card (bulk-chat round 2).
    for (const button of screen.getAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })) {
      expect(button).toHaveAttribute('data-variant', 'secondary');
    }
  });

  // Review 2026-12-05, triage-f2: one primary at most in the block.
  it('draws one primary in the block when two actions wait', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            verdict: 'true_positive',
            actions: [
              { id: 'e1', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.', waits: true },
              { id: 'c1', title: 'Add a comment', tag: 'comment', rationale: 'Note it.', waits: true },
            ],
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('actions-head').textContent).toBe('2 actions wait on you');
    const block = screen.getByTestId('recommended-actions');
    expect(block.querySelectorAll('button[data-variant="primary"]')).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Escalate to case' })).toHaveAttribute('data-variant', 'primary');
    expect(screen.getByRole('button', { name: 'Add comment' })).toHaveAttribute('data-variant', 'secondary');
  });

  // NEGATIVE CONTROL. An action that the server rules as waiting still counts.
  it('counts an action that waits by the rule of the server', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({
            verdict: 'true_positive',
            actions: [
              { id: 'e1', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.', waits: true },
              { ...appliedAction, id: 'a9', applied: false, waits: false },
            ],
          })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/1 action waits on you/)).toBeTruthy();
    // The action that waits holds the one primary. The other is secondary.
    expect(screen.getByRole('button', { name: 'Escalate to case' })).toHaveAttribute('data-variant', 'primary');
    // The two Acknowledge buttons of the card (bulk-chat round 2).
    for (const button of screen.getAllByRole('button', { name: /^Acknowledge (this alert|rule)/ })) {
      expect(button).toHaveAttribute('data-variant', 'secondary');
    }
  });

  it('still counts a genuinely un-executed action of an older server', () => {
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ actions: [{ ...appliedAction, applied: false }] })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/1 action waits on you/)).toBeTruthy();
  });
});

describe('empty investigation chat', () => {
  it('renders suggested starter questions when the thread is empty', async () => {
    render(
      <MemoryRouter>
        <WithChat>
          <Investigation inv={baseInv({ seedChat: [] })} layout="drawer" />
        </WithChat>
      </MemoryRouter>,
    );
    // The chat is the Ask soc-ai panel. The drawer header opens it.
    fireEvent.click(screen.getAllByRole('button', { name: 'Ask soc-ai about this investigation' })[0]);
    // The questions show after the read of the thread.
    expect(await screen.findByText('Why not a true positive?')).toBeTruthy();
    expect(screen.getByText(/Ask a follow-up about this investigation/i)).toBeTruthy();
  });
});

describe('recommended actions of an investigation that a campaign holds', () => {
  const campaign = {
    id: 7,
    title: 'actor-a against web-1',
    status: 'open' as const,
    stage: 'action' as const,
    differs: false,
    decision: null,
    waitsSince: '2026-10-24T00:40:00Z',
  };
  const waiting: RecommendedAction = { id: 'a2', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.' };

  it('counts no action that waits, and each card names the campaign', () => {
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ verdict: 'true_positive', actions: [waiting], campaign })} layout="page" />
      </MemoryRouter>,
    );
    // The escalate stays open, so the head names it (triage-f2).
    expect(screen.getByTestId('actions-head').textContent).toBe(
      'One optional step: open a Security Onion case for the alert.',
    );
    expect(screen.getByTestId('action-campaign')).toHaveTextContent('Decide on the campaign.');
  });

  it('offers no Escalate button and sends the analyst to the case on the campaign', () => {
    const blocked: RecommendedAction = {
      ...waiting,
      blockedReason: 'Open the case on the campaign.',
      noteCode: 'campaign',
      note: 'Part of the campaign actor-a against web-1. Decide on the campaign.',
      noteHref: '/campaigns/7',
    };
    render(
      <MemoryRouter>
        <Investigation inv={baseInv({ verdict: 'true_positive', actions: [blocked], campaign })} layout="page" />
      </MemoryRouter>,
    );
    // The campaign waits, so the block names it in the place of "Nothing waits
    // on you." (WK-05).
    expect(screen.queryByText('Nothing waits on you.')).toBeNull();
    expect(screen.getByTestId('decision-on-campaign')).toHaveTextContent('The decision is on campaign 7.');
    fireEvent.click(within(screen.getByTestId('locked-actions-fold')).getByRole('button'));
    const line = screen.getByTestId('action-campaign-case');
    expect(line).toHaveTextContent('Part of the campaign actor-a against web-1. Open the case on the campaign.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' }).getAttribute('href')).toBe('/campaigns/7');
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
  });

  it('still counts the action of a verdict that differs', () => {
    // NEGATIVE CONTROL. A verdict that differs waits under its own rules.
    render(
      <MemoryRouter>
        <Investigation
          inv={baseInv({ verdict: 'true_positive', actions: [waiting], campaign: { ...campaign, differs: true } })}
          layout="page"
        />
      </MemoryRouter>,
    );
    expect(screen.getByText(/1 action waits on you/)).toBeTruthy();
    expect(screen.queryByTestId('action-campaign')).toBeNull();
  });
});
