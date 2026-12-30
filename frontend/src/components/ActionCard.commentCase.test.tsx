// The comment card and its case (range walk 2026-11-22, w2). The walk could
// not add a case comment in any state: the card named no case, and it said
// "Escalate the alert first" on an investigation whose Escalate the campaign
// blocks. The card now names the one case that the server bound, and with no
// case it states the one step that opens one, with a link. The negative
// controls: a card with no case of the server names none, and a block of
// another rule keeps its own words.
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

vi.mock('../lib/api', () => ({
  getActionScope: vi.fn(),
}));

import { ActionCard } from './ActionCard';

const comment: RecommendedAction = {
  id: 'a1',
  title: 'Add case comment',
  tag: 'comment',
  rationale: 'Record the port on the case.',
};
const held = {
  id: 7,
  title: 'actor-a against web-1',
  status: 'open' as const,
  stage: 'action' as const,
  differs: false,
  decision: 'case' as const,
  decidedAt: '2026-11-22T21:17:00Z',
};
const CASE = { id: 'case-77', url: 'https://so.example.test/#/case/case-77' };

function mount(action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) {
  const props = {
    action,
    index: 1,
    invId: 'INV-1',
    onExecute: vi.fn(),
    onDismiss: vi.fn(),
    onUndoDismiss: vi.fn(),
    ...over,
  };
  render(
    <MemoryRouter>
      <ActionCard {...props} />
    </MemoryRouter>,
  );
  return props;
}

describe('ActionCard comment and its case', () => {
  it('names the case of the campaign with its link, and the confirm names it too', () => {
    const p = mount({ ...comment, case: CASE, caseFrom: 'campaign' }, { campaign: held });
    const scope = screen.getByTestId('action-scope');
    expect(scope).toHaveTextContent(
      'Add a comment to Security Onion case case-77. The case belongs to the campaign actor-a against web-1.',
    );
    const link = within(scope).getByRole('link', { name: 'case-77' });
    expect(link).toHaveAttribute('href', CASE.url);
    expect(link).toHaveAttribute('target', '_blank');
    fireEvent.click(screen.getByRole('button', { name: /Add comment/ }));
    // Negative control: the first click opens the confirm and writes nothing.
    expect(p.onExecute).not.toHaveBeenCalled();
    expect(screen.getByTestId('action-confirm')).toHaveTextContent(
      'This writes to Security Onion. Add a comment to Security Onion case case-77. The case belongs to the campaign actor-a against web-1.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add the comment' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  // The source `escalate` covers two receipts: the escalate opened the case,
  // or it found the alert on a case and opened none. The card said "This
  // investigation opened the case." for both (review 2026-11-22, C8). The
  // sentence states what holds for both.
  it('names the case that the escalate of the investigation recorded', () => {
    mount({ ...comment, case: { id: 'case-own', url: null }, caseFrom: 'escalate' });
    const scope = screen.getByTestId('action-scope');
    expect(scope.textContent).toBe(
      'Add a comment to Security Onion case case-own. soc-ai recorded this case when a person escalated this investigation.',
    );
    expect(scope).not.toHaveTextContent('opened the case');
    // A case with no page reads as its id.
    expect(within(scope).queryByRole('link')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Add comment/ }));
    const confirm = screen.getByTestId('action-confirm');
    expect(confirm).toHaveTextContent(
      'This writes to Security Onion. Add a comment to Security Onion case case-own. soc-ai recorded this case when a person escalated this investigation.',
    );
    expect(confirm).not.toHaveTextContent('opened the case');
  });

  it('NEGATIVE CONTROL: a case with no source of the server states no source', () => {
    mount({ ...comment, case: { id: 'case-own', url: null } });
    expect(screen.getByTestId('action-scope').textContent).toBe('Add a comment to Security Onion case case-own.');
  });

  // No stored receipt shows a case. The card read "the Security Onion case
  // this investigation opened" above the block "This investigation opened no
  // Security Onion case." (review 2026-11-22, V4).
  it('names no case of the investigation on a card with no case of the server', () => {
    mount(comment);
    expect(screen.getByTestId('action-scope').textContent).toBe('Add a comment to a Security Onion case.');
  });

  it('states the step on the campaign with its link while the campaign has no case, and is no button', () => {
    const waiting = { ...held, decision: null, decidedAt: null };
    const p = mount(
      {
        ...comment,
        blockedCode: 'no_campaign_case',
        blockedReason:
          'The campaign of this investigation has no Security Onion case. Open the case on the campaign.',
        noteCode: 'campaign',
        note: 'Part of the campaign actor-a against web-1. Decide on the campaign.',
        noteHref: '/campaigns/7',
      },
      { campaign: waiting },
    );
    const line = screen.getByTestId('action-campaign-case');
    expect(line).toHaveTextContent(
      'Part of the campaign actor-a against web-1. The campaign of this investigation has no Security Onion case. Open the case on the campaign.',
    );
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    // The walk met a disabled button with a step that the page did not offer.
    expect(screen.queryByRole('button', { name: /Add comment/ })).toBeNull();
    expect(screen.queryByTestId('action-blocked')).toBeNull();
    expect(screen.queryByTestId('action-campaign')).toBeNull();
    expect(screen.queryByTestId('action-scope')).toBeNull();
    expect(screen.getByRole('button', { name: /Dismiss/ })).toBeEnabled();
    expect(p.onExecute).not.toHaveBeenCalled();
  });

  it('keeps the fact of the missing case on a campaign with a decision in force', () => {
    const closed = { ...held, decision: 'closed' as const, decidedAt: '2026-11-15T14:02:00Z' };
    const reason =
      'The campaign of this investigation has no Security Onion case. The analyst closed the campaign on 2026-11-15 14:02 UTC. No action waits.';
    mount({ ...comment, blockedCode: 'no_campaign_case', blockedReason: reason, noteHref: '/campaigns/7' }, { campaign: closed });
    expect(screen.getByTestId('action-campaign-case')).toHaveTextContent(
      `Part of the campaign actor-a against web-1. ${reason}`,
    );
  });

  it('offers the escalate of the page as the step of a comment with no case', () => {
    const onEscalateFirst = vi.fn();
    mount(
      {
        ...comment,
        blockedCode: 'no_case_for_comment',
        blockedReason: 'This investigation opened no Security Onion case. Escalate the alert first.',
      },
      { onEscalateFirst },
    );
    const blocked = screen.getByTestId('action-blocked');
    expect(blocked).toHaveTextContent('This investigation opened no Security Onion case. Escalate the alert first.');
    expect(screen.getByTestId('action-scope').textContent).toBe('Add a comment to a Security Onion case.');
    // A blocked write is no button (shell-f1).
    expect(screen.queryByRole('button', { name: /Add comment/ })).toBeNull();
    fireEvent.click(within(blocked).getByRole('button', { name: 'Escalate to case' }));
    expect(onEscalateFirst).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: no step link when the page has no escalate to press, or for another rule', () => {
    const { unmount } = render(
      <MemoryRouter>
        <ActionCard
          action={{
            ...comment,
            blockedCode: 'no_case_for_comment',
            blockedReason: 'This investigation opened no Security Onion case. Escalate the alert first.',
          }}
          index={1}
          invId="INV-1"
          onExecute={vi.fn()}
          onDismiss={vi.fn()}
          onUndoDismiss={vi.fn()}
        />
      </MemoryRouter>,
    );
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
    unmount();
    mount(
      { ...comment, case: CASE, caseFrom: 'campaign', blockedCode: 'analyst_verdict', blockedReason: 'An analyst set the verdict to false positive.' },
      { campaign: held, onEscalateFirst: vi.fn() },
    );
    expect(screen.queryByTestId('action-escalate-first')).toBeNull();
    expect(screen.queryByTestId('action-campaign-case')).toBeNull();
    expect(screen.getByTestId('action-blocked')).toHaveTextContent('An analyst set the verdict to false positive.');
    // A blocked write is no button (shell-f1).
    expect(screen.queryByRole('button', { name: /Add comment/ })).toBeNull();
  });
});
