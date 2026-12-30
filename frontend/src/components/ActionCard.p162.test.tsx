// The action card after the dogfood of 1.6.3: AL-05 and CI-07 (the scope of an
// escalate before the press), AL-19 (the height after a dismissal), CI-28 (the
// name of the Dismiss), CI-31 (the text of a comment) and WK-19 (the question).
import { act, createEvent, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

const getActionScope = vi.fn();
const getDismissScope = vi.fn();
vi.mock('../lib/api', () => ({
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  onNeedsYouChanged: () => () => undefined,
}));

import { ActionCard, ESCALATE_COUNT_FAILED, rationaleWithoutScope } from './ActionCard';
import { DEMO_ACTION_NOTE, DemoProvider } from '../lib/demo';
import { DRAWER_ESCALATE_TITLE } from '../lib/escalateScope';

const esc: RecommendedAction = { id: 'a1', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.' };
const ONE = 'Open one Security Onion case for this alert.';
const SCOPE =
  'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days.';
const NEXT = 'The next step states the count.';

type Props = Parameters<typeof ActionCard>[0];
const el = (action: RecommendedAction, over: Partial<Props> = {}) => (
  <ActionCard
    action={action}
    index={0}
    invId="INV-1"
    onExecute={vi.fn()}
    onDismiss={vi.fn()}
    onUndoDismiss={vi.fn()}
    {...over}
  />
);
const button = (name: string | RegExp) => screen.getByRole('button', { name });
const card = () => screen.getByTestId('action-card-0');

beforeEach(() => {
  getActionScope.mockReset().mockResolvedValue(null);
  getDismissScope.mockReset().mockResolvedValue({ leaves: [] });
});
afterEach(() => vi.restoreAllMocks());

describe('the scope of an escalate before the press (AL-05, CI-07)', () => {
  it('names the other alerts of the rule, and reads no scope', () => {
    render(el(esc));
    expect(screen.getByTestId('action-scope').textContent).toBe(`${SCOPE} ${NEXT}`);
    expect(getActionScope).not.toHaveBeenCalled();
  });

  it('promises no next step on a card that offers no write', () => {
    render(el({ ...esc, blockedReason: 'An analyst set the verdict to false positive.', blockedCode: 'analyst_verdict' }));
    expect(screen.getByTestId('action-scope').textContent).toBe(SCOPE);
  });

  it('states one scope while the confirm is open: the write of the press', async () => {
    getActionScope.mockRejectedValue(new Error('no answer'));
    render(el(esc));
    fireEvent.click(button('Escalate to case'));
    await act(async () => {});
    // The read failed, so the question says so, and the press writes the one alert.
    expect(screen.getByTestId('action-confirm')).toHaveTextContent(ESCALATE_COUNT_FAILED);
    expect(card()).not.toHaveTextContent(ONE);
    expect(card()).not.toHaveTextContent('soc-ai attaches the alerts of this rule');
    fireEvent.click(button('Cancel'));
    expect(screen.getByTestId('action-scope').textContent).toBe(`${SCOPE} ${NEXT}`);
  });

  // The demo gives no count, so it promises none. Its confirm and its result
  // named one alert under a hint that named the alerts of the rule (NY-09).
  it('states the same scope in each step of the demo', () => {
    render(<DemoProvider demo>{el({ ...esc, blockedReason: DEMO_ACTION_NOTE }, { waitsBlocked: true })}</DemoProvider>);
    expect(screen.getByTestId('action-scope').textContent).toBe(SCOPE);
    fireEvent.click(button('Escalate to case'));
    expect(screen.getByTestId('action-confirm')).toHaveTextContent(`This writes to Security Onion. ${SCOPE}`);
    expect(card()).not.toHaveTextContent(ONE);
    fireEvent.click(button('Open the case'));
    expect(screen.getByTestId('action-demo-result').textContent).toBe(
      'Recorded result. A live deployment opens one Security Onion case and attaches the alerts of this rule on the same machines. The demo changes no record.',
    );
  });

  // The buttons under the sentence are "Confirm dismiss" and Cancel then (WK-19).
  it('promises no next step while the Dismiss question is open', () => {
    render(el(esc));
    fireEvent.click(button('Dismiss this action'));
    expect(screen.getByTestId('action-scope').textContent).toBe(SCOPE);
    fireEvent.click(button('Cancel'));
    expect(screen.getByTestId('action-scope').textContent).toBe(`${SCOPE} ${NEXT}`);
  });

  it('takes the old sentence out of a stored reason', () => {
    render(el({ ...esc, rationale: 'The host sent a beacon. Open a Security Onion case for this alert.' }));
    expect(screen.getByTestId('action-rationale').textContent).toBe('The host sent a beacon.');
    fireEvent.click(button('Dismiss this action'));
    expect(screen.getByTestId('action-rationale').textContent).toBe('The host sent a beacon.');
    // NEGATIVE CONTROLS: a sentence that says more stays, and the sentence on
    // an alert stays beside the scope of a finding.
    expect(rationaleWithoutScope('Open a case for the exploit requests.', `${SCOPE} ${NEXT}`)).toBe(
      'Open a case for the exploit requests.',
    );
    expect(rationaleWithoutScope('Open a case for this alert.', 'Open one Security Onion case for this finding.')).toBe(
      'Open a case for this alert.',
    );
  });

  it('writes "this rule" in the offer under the card', () => {
    expect(DRAWER_ESCALATE_TITLE).toBe(
      'Open one Security Onion case for each pair of machines and attach the alerts of this rule from the last 24 hours. One press takes at most 25 alerts.',
    );
  });
});

describe('the Dismiss of the card (CI-28, WK-19)', () => {
  const CASES = [{ id: 'case-a', url: null }];

  it('names its object', () => {
    render(el(esc));
    expect(button('Dismiss this action')).toBeEnabled();
  });

  it('is absent on a card with nothing to write', () => {
    render(el({ ...esc, waits: false }, { cases: CASES, casesComplete: true }));
    expect(screen.getByTestId('action-cases')).toBeInTheDocument();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('NEGATIVE CONTROL: stays on a blocked card that Needs you holds, and on one that still waits', () => {
    const { rerender } = render(
      el({ ...esc, waits: false, blockedReason: 'The alert is on a case.' }, { cases: CASES, waitsBlocked: true }),
    );
    expect(button('Dismiss this action')).toBeEnabled();
    rerender(el({ ...esc, waits: true }, { cases: CASES }));
    expect(button('Dismiss this action')).toBeEnabled();
  });

  const WORDS = 'The press dismisses this recommended action. soc-ai records your name and the time. You can undo it.';

  it('asks with statements, and names a true positive', () => {
    render(el(esc, { verdict: 'true_positive' }));
    fireEvent.click(button('Dismiss this action'));
    expect(screen.getByTestId('dismiss-confirm')).toHaveTextContent(`This investigation is a true positive. ${WORDS}`);
    expect(button('Cancel')).toHaveFocus();
    // D-07: the write stays first in a question of a card.
    expect(button('Confirm dismiss').compareDocumentPosition(button('Cancel')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it.each(['false_positive', 'needs_more_info', undefined] as const)(
    'NEGATIVE CONTROL: names no true positive for %s',
    (verdict) => {
      render(el(esc, { verdict }));
      fireEvent.click(button('Dismiss this action'));
      expect(screen.getByTestId('dismiss-confirm')).toHaveTextContent(WORDS);
      expect(screen.getByTestId('dismiss-confirm')).not.toHaveTextContent('true positive');
    },
  );
});

describe('the height of the card after "Confirm dismiss" (AL-19)', () => {
  const dismissal = { by: 'analyst', at: '2026-11-22T21:00:00Z' };
  const height = () => card().style.minHeight;

  /** Press "Confirm dismiss" on a card of 180 px with its button at 0 to 100. */
  async function confirmDismiss(detail: number) {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      return this.tagName === 'BUTTON' ? new DOMRect(0, 100, 100, 32) : new DOMRect(0, 0, 400, 180);
    });
    const view = render(<>{el(esc)}<button>Next block</button></>);
    fireEvent.click(button('Dismiss this action'));
    await waitFor(() => expect(button('Confirm dismiss')).toBeEnabled());
    fireEvent.click(button('Confirm dismiss'), { detail });
    const settle = (over: Partial<Props>) => view.rerender(<>{el(esc, over)}<button>Next block</button></>);
    settle({ dismissal });
    return settle;
  }
  const move = (to: Element, clientX: number, clientY: number) => {
    // jsdom has no PointerEvent, so the event takes the place of the pointer here.
    const e = createEvent('pointermove', to, { bubbles: true });
    Object.defineProperties(e, { clientX: { value: clientX }, clientY: { value: clientY } });
    fireEvent(to, e);
  };

  it('keeps the height until the pointer leaves the card', async () => {
    await confirmDismiss(1);
    expect(screen.getByTestId('action-dismissed')).toBeInTheDocument();
    expect(height()).toBe('180px');
    // The pointer moves in the card, and a move of the page under a pointer
    // that rests on the place of the press is no move of the pointer.
    move(card(), 50, 170);
    move(button('Next block'), 50, 110);
    expect(height()).toBe('180px');
    move(button('Next block'), 50, 300);
    expect(height()).toBe('');
  });

  it('keeps the height of a press from the keyboard until the focus leaves the card', async () => {
    await confirmDismiss(0);
    expect(card()).toHaveFocus();
    act(() => button('Undo the dismissal').focus());
    expect(height()).toBe('180px');
    act(() => button('Next block').focus());
    expect(height()).toBe('');
  });

  it('releases the height when the dismissal failed', async () => {
    const settle = await confirmDismiss(1);
    settle({ dismissError: 'soc-ai did not store the change. Try again.' });
    expect(height()).toBe('');
  });
});

describe('the text of a comment (CI-31)', () => {
  const TEXT = 'The upload used port 8080.\nThe host is ws-1.';
  const comment: RecommendedAction = {
    id: 'a2',
    title: 'Add case comment',
    tag: 'comment',
    rationale: 'Record the port on the case.',
    case: { id: 'case-77', url: null },
    commentText: TEXT,
  };
  const text = () => screen.getByTestId('comment-text');

  it('prints the text on the card, and in the confirm', () => {
    render(el(comment));
    expect(text()).toHaveTextContent('Text of the comment');
    expect(text().textContent).toContain(TEXT);
    fireEvent.click(button('Add comment'));
    // The text shows one time: in the confirm.
    expect(screen.getByTestId('action-confirm')).toContainElement(text());
    expect(text().textContent).toContain(TEXT);
  });

  it('prints the text on a comment that waits for a case', () => {
    render(el({ ...comment, case: null, blockedReason: 'No case.', blockedCode: 'no_case_for_comment' }));
    expect(text().textContent).toContain(TEXT);
  });

  it('NEGATIVE CONTROL: prints no empty label for an older server', () => {
    render(el({ ...comment, commentText: undefined }));
    fireEvent.click(button('Add comment'));
    expect(screen.queryByTestId('comment-text')).toBeNull();
  });
});
