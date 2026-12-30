// The action card after the second visual dogfood (lane action-cards).
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

const getActionScope = vi.hoisted(() => vi.fn());
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getActionScope,
  getDismissScope: vi.fn().mockResolvedValue({ leaves: 0, total: 1, stays: ['INV-1'] }),
}));

import { ActionCard, ESCALATE_COUNT_FAILED, PairCasesLine, PairNoteLine } from './ActionCard';

const waiting: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.' };

const card = (action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) => (
  <MemoryRouter>
    <ActionCard action={action} index={0} invId="INV-1" onExecute={vi.fn()} onDismiss={vi.fn()} onUndoDismiss={vi.fn()} {...over} />
  </MemoryRouter>
);

beforeEach(() => {
  getActionScope.mockReset();
  getActionScope.mockResolvedValue({ scope: 'alert', count: 1, sentence: 'One.', held: 0, pairAlerts: 0 });
});

describe('the reason of the card (CI2-01)', () => {
  it('holds no field name, tool id or document id', () => {
    render(
      card({
        ...waiting,
        rationale:
          'The rule fired (alert.rule_name, event_raw.signature_severity); the pair is first-seen (tool t_prevalence). The certificate agrees (id fQ7cTp8BwxVkvmc70vqw).',
      }),
    );
    expect(screen.getByTestId('action-rationale').textContent).toBe(
      'The rule fired; the pair is first-seen. The certificate agrees.',
    );
  });

  it('NEGATIVE CONTROL: keeps the name of a file, a machine and an account in a bracket', () => {
    const rationale =
      'The host ran an unsigned program (update_svc.exe) and reached (cdn_sync.example.com) with an account (svc_sql_prod).';
    render(card({ ...waiting, rationale }));
    expect(screen.getByTestId('action-rationale').textContent).toBe(rationale);
  });

  it('does not repeat a headline that differs in the citations alone', () => {
    render(card({ ...waiting, rationale: 'The pair is first-seen (tool t_prevalence).' }, { headline: 'The pair is first-seen.' }));
    expect(screen.queryByTestId('action-rationale')).toBeNull();
  });
});

// The hold after an escalate that Security Onion did not answer (decision E-35).
describe('the hold of an escalate with no answer (CI2-02)', () => {
  const NOW = new Date('2026-12-27T08:42:10Z');
  const held: RecommendedAction = {
    ...waiting,
    pendingNote: 'An earlier escalate got no answer from Security Onion. A case can exist.',
    heldUntil: '2026-12-27T08:57:00Z',
  };
  const FAILED =
    'Security Onion did not confirm that it opened the case. Open Status to see the state of Security Onion. soc-ai opens no other case for this alert for 15 minutes.';
  const write = () => screen.queryByRole('button', { name: /^(?:Escalate to case|Retry)$/ });
  const status = () => screen.getByRole('link', { name: 'Open Status' });

  beforeEach(() => {
    vi.useFakeTimers({ now: NOW });
  });
  afterEach(() => vi.useRealTimers());

  it('offers no write beside the note, and states when the next press can run', () => {
    render(card(held));
    expect(write()).toBeNull();
    expect(screen.getByTestId('action-pending-note')).toHaveTextContent('A case can exist.');
    expect(screen.getByTestId('action-hold')).toHaveTextContent('You can escalate this alert again at 08:57 UTC.');
    expect(status()).toHaveAttribute('href', '/operate');
    // The write that the card does not offer has no scope line.
    expect(screen.queryByTestId('action-scope')).toBeNull();
    // The dismissal writes nothing to Security Onion, so it stays.
    expect(screen.getByRole('button', { name: 'Dismiss this action' })).toBeEnabled();
  });

  it('puts the time and the link under the error of the press, one time', () => {
    render(card(held, { decision: 'failed', message: FAILED }));
    expect(write()).toBeNull();
    expect(screen.getAllByTestId('action-hold')).toHaveLength(1);
    expect(screen.getByTestId('action-error').nextElementSibling).toBe(screen.getByTestId('action-hold'));
  });

  it('brings the write back when the hold ends, with no reload', () => {
    render(card(held));
    act(() => void vi.advanceTimersByTime(14 * 60_000));
    expect(write()).toBeNull();
    act(() => void vi.advanceTimersByTime(60_000));
    expect(write()).toBeEnabled();
    expect(write()?.className).toBe(screen.getByRole('button', { name: 'Dismiss this action' }).className);
    expect(screen.getByTestId('action-pending-note')).toBeTruthy();
    expect(screen.queryByTestId('action-hold')).toBeNull();
  });

  it('opens no question for a request of the chat', () => {
    const { rerender } = render(card(held, { confirmRequest: 1 }));
    rerender(card(held, { confirmRequest: 2 }));
    expect(screen.queryByTestId('action-confirm')).toBeNull();
  });

  it('NEGATIVE CONTROL: a hold that ended, no hold, and a blocked escalate state no time', () => {
    for (const action of [
      { ...held, heldUntil: '2026-12-27T08:42:00Z' },
      { ...held, heldUntil: null },
      waiting,
    ]) {
      const { unmount } = render(card(action));
      expect(write()).toBeEnabled();
      expect(screen.queryByTestId('action-hold')).toBeNull();
      unmount();
    }
    render(card({ ...held, blockedReason: 'An analyst set the verdict to false positive.', blockedCode: 'analyst_verdict' }));
    expect(screen.queryByTestId('action-hold')).toBeNull();
  });

  it('links Status under each error that names it, and under no other error', () => {
    const { rerender } = render(card(waiting, { decision: 'failed', message: 'Check the Audit trail row on the Status page.' }));
    expect(status()).toBeTruthy();
    expect(write()).toHaveTextContent('Retry');
    rerender(card(waiting, { decision: 'failed', message: 'The request failed.' }));
    expect(screen.queryByRole('link', { name: 'Open Status' })).toBeNull();
  });
});

describe('the question of a comment (CI2-16)', () => {
  const comment: RecommendedAction = {
    id: 'a0',
    title: 'Add case comment',
    tag: 'comment',
    rationale: 'Note it.',
    case: { id: 'case-7', url: null },
    caseFrom: 'escalate',
    commentText: 'The host is clean.',
  };
  const RECORDED = 'soc-ai recorded this case when a person escalated this investigation.';

  it('names the case one time', () => {
    render(card(comment));
    expect(screen.getByTestId('action-scope')).toHaveTextContent(
      `Add a comment to Security Onion case case-7. ${RECORDED}`,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Add comment' }));
    expect(screen.queryByTestId('action-scope')).toBeNull();
    expect(screen.getByTestId('action-confirm')).toHaveTextContent(RECORDED);
    expect(screen.getByTestId('action-card-0').textContent?.split('case-7')).toHaveLength(2);
  });
});

// The question named one alert as a fact after a failed count (review 1).
describe('the question of the card after a failed count (NY2-05)', () => {
  const ask = async () => {
    const onExecute = vi.fn();
    render(card(waiting, { onExecute }));
    fireEvent.click(screen.getByRole('button', { name: 'Escalate to case' }));
    await act(async () => {});
    return onExecute;
  };

  it.each([
    ['the server', () => getActionScope.mockResolvedValue({ scope: 'alert', count: null, sentence: 'x', held: 0, pairAlerts: 0 })],
    ['the console', () => getActionScope.mockRejectedValue(new Error('no answer'))],
  ])('says that soc-ai cannot count the alerts when the read of %s failed', async (_who, fail) => {
    fail();
    const onExecute = await ask();
    const question = screen.getByTestId('action-confirm');
    expect(question).toHaveTextContent(`This writes to Security Onion. ${ESCALATE_COUNT_FAILED}`);
    expect(question).not.toHaveTextContent('Open one Security Onion case for this alert.');
    fireEvent.click(screen.getByRole('button', { name: 'Open the case' }));
    expect(onExecute).toHaveBeenCalledWith('group');
  });

  it('NEGATIVE CONTROL: a count of one alert names the alert', async () => {
    await ask();
    expect(screen.getByTestId('action-confirm')).toHaveTextContent('Open one Security Onion case for this alert.');
    expect(screen.getByTestId('action-confirm')).not.toHaveTextContent('cannot count');
  });
});

// A caution is neutral text, and amber marks the icon alone (AL-30).
describe('the tone of the two questions (AL-30)', () => {
  it.each([
    ['Escalate to case', 'action-confirm'],
    ['Dismiss this action', 'dismiss-confirm'],
  ])('keeps amber for the icon of "%s"', async (name, testId) => {
    render(card(waiting));
    fireEvent.click(screen.getByRole('button', { name }));
    await act(async () => {});
    const question = screen.getByTestId(testId);
    expect(question.querySelector('svg')?.getAttribute('class')).toContain('text-warn');
    const amber = [...question.querySelectorAll('.text-warn')].map((e) => e.tagName.toLowerCase());
    expect(amber).toEqual(['svg']);
  });
});

describe('the lines of the pair (X-04)', () => {
  it('stand inside a paragraph with no fault of the markup', () => {
    const fault = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      render(
        <MemoryRouter>
          <p>
            <PairCasesLine cases={[{ id: 'case-7', url: null }]} className="mt-1" />
            <PairNoteLine note="Case case-8 is open." className="mt-1" />
          </p>
        </MemoryRouter>,
      );
      expect(fault).not.toHaveBeenCalled();
      for (const id of ['pair-cases', 'pair-note']) expect(screen.getByTestId(id)).toHaveClass('block', 'mt-1');
    } finally {
      fault.mockRestore();
    }
  });
});
