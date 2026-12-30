// The comment card of the investigation page (range walk 2026-11-22, w2).
// The press sends the case that the card named, so the server can refuse a
// press when its records give another case. A comment that waits on the
// escalate of the page offers that escalate as its step. The negative
// control: an escalate that the page cannot press is no step.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const executeAction = vi.fn();
const dismissAction = vi.fn();
const restoreAction = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
  executeAction: (...a: unknown[]) => executeAction(...a),
  dismissAction: (...a: unknown[]) => dismissAction(...a),
  restoreAction: (...a: unknown[]) => restoreAction(...a),
}));

// What the page lends the chat panel, as of the last render.
const chatScope = vi.hoisted(() => ({ onEscalate: undefined as (() => void) | undefined }));
vi.mock('../lib/chatScope', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatScope')>()),
  useChatScope: (reg: { investigation?: { onEscalate?: () => void } } | null) => {
    chatScope.onEscalate = reg?.investigation?.onEscalate;
  },
}));

import { Investigation } from './Investigation';

const escalate: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const comment: RecommendedAction = { id: 'a1', title: 'Add case comment', tag: 'comment', rationale: 'Record the port.' };
const NO_CASE = 'This investigation opened no Security Onion case. Escalate the alert first.';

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
    rationale: 'An upload.',
    summary: [{ t: 'text', v: 'An upload.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

const mount = (actions: RecommendedAction[]) =>
  render(
    <MemoryRouter>
      <Investigation inv={inv(actions)} layout="page" />
    </MemoryRouter>,
  );

beforeEach(() => {
  executeAction.mockReset();
  dismissAction.mockReset();
  restoreAction.mockReset();
  // jsdom has no scrollIntoView. The step scrolls to the escalate card.
  Element.prototype.scrollIntoView = vi.fn();
});

describe('the comment card of the investigation page', () => {
  it('sends the case that the card named with the press', async () => {
    executeAction.mockResolvedValue({ status: 'executed', title: 'Add case comment', detail: 'Comment added to case case-77.' });
    mount([
      { ...escalate, applied: true, appliedBy: 'analyst', appliedAt: '2026-11-22T20:50:00Z' },
      { ...comment, case: { id: 'case-77', url: null }, caseFrom: 'escalate' },
    ]);
    const card = screen.getByTestId('action-card-1');
    fireEvent.click(within(card).getByRole('button', { name: /Add comment/ }));
    fireEvent.click(within(card).getByRole('button', { name: 'Add the comment' }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledTimes(1));
    expect(executeAction).toHaveBeenCalledWith('INV-1', 1, undefined, false, 'case-77');
  });

  it('opens the confirm of the escalate card from the step of the comment', () => {
    mount([escalate, { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE }]);
    expect(within(screen.getByTestId('action-card-0')).queryByTestId('action-confirm')).toBeNull();
    fireEvent.click(screen.getByTestId('action-escalate-first'));
    expect(within(screen.getByTestId('action-card-0')).getByTestId('action-confirm')).toHaveTextContent(
      'Open one Security Onion case for this alert.',
    );
    // The step opens a confirm. It writes nothing.
    expect(executeAction).not.toHaveBeenCalled();
  });

  // The step showed during the hold of an escalate with no answer, and its
  // press did nothing, because the card offers no write then (CI2-02).
  it('offers no step during the hold of the escalate, and offers it after', () => {
    const blocked = { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE } as const;
    const held = (minutes: number) => ({
      ...escalate,
      pendingNote: 'An earlier escalate got no answer from Security Onion. A case can exist.',
      heldUntil: new Date(Date.now() + minutes * 60_000).toISOString(),
    });
    const { unmount } = mount([held(15), blocked]);
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
    unmount();
    mount([held(-1), blocked]);
    expect(screen.getByTestId('action-escalate-first')).toBeInTheDocument();
  });

  // The step tested the escalate card with the dismissal of this tab, and
  // opened the card that the stored record gave. After an Undo the page reads
  // no new record, so the stored flag still said "dismissed": the link showed
  // and the press did nothing (review 2026-11-22, C7).
  it('opens the confirm of the escalate card after an Undo of a stored dismissal', async () => {
    restoreAction.mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-22T21:00:00Z' });
    mount([
      { ...escalate, dismissed: true, dismissedBy: 'analyst', dismissedAt: '2026-11-22T20:50:00Z' },
      { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE },
    ]);
    // A dismissed escalate is no step.
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
    fireEvent.click(within(screen.getByTestId('action-card-0')).getByRole('button', { name: /Undo/ }));
    expect(restoreAction).toHaveBeenCalledWith('INV-1', 0);
    fireEvent.click(await screen.findByTestId('action-escalate-first'));
    expect(within(screen.getByTestId('action-card-0')).getByTestId('action-confirm')).toHaveTextContent(
      'Open one Security Onion case for this alert.',
    );
    await waitFor(() => expect(Element.prototype.scrollIntoView).toHaveBeenCalledTimes(1));
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: an escalate that this tab dismissed is no step', async () => {
    dismissAction.mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-22T21:00:00Z' });
    mount([escalate, { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE }]);
    expect(screen.getByTestId('action-escalate-first')).toBeInTheDocument();
    const card = screen.getByTestId('action-card-0');
    fireEvent.click(within(card).getByRole('button', { name: /Dismiss/ }));
    // The confirm holds the press until the server states what the dismissal
    // does to Needs you (lab round 2026-11-22, EX3a).
    await waitFor(() => expect(within(card).getByRole('button', { name: /Confirm dismiss/ })).toBeEnabled());
    fireEvent.click(within(card).getByRole('button', { name: /Confirm dismiss/ }));
    await within(card).findByTestId('action-dismissed');
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
    expect(within(card).queryByTestId('action-confirm')).toBeNull();
  });

  // The escalate found the alert on a case and opened none. One page then
  // read "soc-ai opened no second case." on the escalate card and "This
  // investigation opened the case." on the comment card (review, C8).
  it('states no source that the escalate card of the same page denies', () => {
    const found = { id: 'case-from-the-group', url: null };
    mount([
      {
        ...escalate,
        applied: true,
        appliedBy: 'analyst',
        appliedAt: '2026-11-22T20:50:00Z',
        appliedDetail: 'This alert is already on Security Onion case case-from-the-group. soc-ai opened no second case.',
        case: found,
      },
      { ...comment, case: found, caseFrom: 'escalate' },
    ]);
    expect(screen.getByTestId('action-card-0')).toHaveTextContent('soc-ai opened no second case.');
    const card = screen.getByTestId('action-card-1');
    expect(within(card).getByTestId('action-scope').textContent).toBe(
      'Add a comment to Security Onion case case-from-the-group. soc-ai recorded this case when a person escalated this investigation.',
    );
    fireEvent.click(within(card).getByRole('button', { name: /Add comment/ }));
    expect(within(card).getByTestId('action-confirm')).toHaveTextContent(
      'Add a comment to Security Onion case case-from-the-group. soc-ai recorded this case when a person escalated this investigation.',
    );
    expect(card).not.toHaveTextContent('opened the case');
  });

  it('NEGATIVE CONTROL: the escalate of the chat still opens the confirm of the escalate card', async () => {
    mount([escalate, { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE }]);
    expect(chatScope.onEscalate).toBeTypeOf('function');
    act(() => chatScope.onEscalate?.());
    expect(within(screen.getByTestId('action-card-0')).getByTestId('action-confirm')).toHaveTextContent(
      'Open one Security Onion case for this alert.',
    );
    await waitFor(() => expect(Element.prototype.scrollIntoView).toHaveBeenCalledTimes(1));
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: an escalate that the page cannot press is no step', () => {
    mount([
      { ...escalate, blockedReason: 'An analyst set the verdict of this alert to false positive.' },
      { ...comment, blockedCode: 'no_case_for_comment', blockedReason: NO_CASE },
    ]);
    // Both cards are blocked, so they fold under one toggle (triage-x7).
    fireEvent.click(within(screen.getByTestId('locked-actions-fold')).getByRole('button'));
    expect(within(screen.getByTestId('action-card-1')).getByTestId('action-blocked')).toHaveTextContent(NO_CASE);
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
  });
});
