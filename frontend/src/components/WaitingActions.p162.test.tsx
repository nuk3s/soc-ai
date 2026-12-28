// The list of waiting actions after the dogfood of 1.6.3: NY-09 (the hint of
// an escalate), WK-19 (the Dismiss question) and CI-31 (the text of a comment).
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { WaitingAction } from '../lib/types';

const getActionScope = vi.fn();
const getDismissScope = vi.fn();
const executeAction = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  executeAction: (...a: unknown[]) => executeAction(...a),
}));

import { WaitingActionLine, actionConfirmText, consequenceText } from './WaitingActions';
import { DEMO_ACTION_NOTE, DemoProvider } from '../lib/demo';
import { ToastProvider } from '../lib/toast';

const RULE = 'ET MALWARE Known C2 Beacon';
const escalate: WaitingAction = {
  id: 'a0',
  index: 0,
  type: 'escalate',
  label: 'Escalate to case',
  target: RULE,
  targetType: 'alert',
  rationale: 'The beacon matches a known C2 address.',
  executable: true,
  reason: null,
};
const comment: WaitingAction = { ...escalate, type: 'comment', label: 'Add comment', target: 'case-7', targetType: 'case' };
const TEXT = 'The upload used port 8080.\nThe host is ws-1.';

function mount(action: WaitingAction, over: Partial<Parameters<typeof WaitingActionLine>[0]> = {}) {
  render(
    <MemoryRouter>
      <ToastProvider>
        <WaitingActionLine
          row={{ id: 'INV-1', name: RULE, ranBy: 'scheduler', verdict: 'true_positive' }}
          action={action}
          onDone={vi.fn()}
          onRestored={vi.fn()}
          {...over}
        />
      </ToastProvider>
    </MemoryRouter>,
  );
}
const confirm = () => screen.getByTestId('waiting-action-confirm');
const press = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }));

beforeEach(() => {
  executeAction.mockReset().mockResolvedValue({ status: 'executed', detail: 'Done.', count: 1 });
  getActionScope.mockReset().mockResolvedValue(null);
  getDismissScope.mockReset().mockResolvedValue({ leaves: [] });
});

describe('the hint of an escalate (NY-09)', () => {
  it('names the alerts of the rule on these machines', () => {
    mount(escalate, { buttonsFirst: true });
    const hint = screen.getByTestId('waiting-action-consequence');
    expect(hint.querySelector('[aria-hidden]')?.textContent).toBe(
      'Opens one Security Onion case for the alerts of this rule on these machines.',
    );
    expect(hint.querySelector('.sr-only')?.textContent).toBe(
      `Opens one Security Onion case for the alerts of ${RULE} on these machines.`,
    );
  });

  it('NEGATIVE CONTROL: the case of a finding or of a lead keeps its sentence', () => {
    expect(consequenceText({ ...escalate, targetType: 'finding', target: 'F' }, RULE)).toBe(
      'Opens a Security Onion case for the finding F.',
    );
    expect(consequenceText({ ...escalate, targetType: 'lead', target: 'Lead 4' }, RULE)).toBe(
      'Opens a Security Onion case for Lead 4.',
    );
  });
});

describe('the scope of an escalate in the demo (NY-09)', () => {
  const SCOPE =
    'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days.';
  const demoRow = (demo: boolean) =>
    render(
      <MemoryRouter>
        <DemoProvider demo={demo}>
          <ToastProvider>
            <WaitingActionLine
              row={{ id: 'INV-1', name: RULE, ranBy: 'scheduler', verdict: 'true_positive' }}
              action={demo ? { ...escalate, executable: false, reason: DEMO_ACTION_NOTE } : escalate}
              onDone={vi.fn()}
              onRestored={vi.fn()}
              buttonsFirst
            />
          </ToastProvider>
        </DemoProvider>
      </MemoryRouter>,
    );

  it('names the alerts of the rule in the hint, in the confirm and in the result', async () => {
    demoRow(true);
    expect(screen.getByTestId('waiting-action-consequence')).toHaveTextContent('for the alerts of this rule on these machines');
    press(/^Escalate to case: /);
    await act(async () => {});
    expect(confirm()).toHaveTextContent(SCOPE);
    expect(confirm()).not.toHaveTextContent('for the alert of');
    press(/^Open the case: /);
    expect(screen.getByTestId('waiting-action-demo-result')).toHaveTextContent(
      'opens one Security Onion case and attaches the alerts of this rule on the same machines.',
    );
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a live row states the write of the press', async () => {
    demoRow(false);
    press(/^Escalate to case: /);
    await act(async () => {});
    expect(confirm()).toHaveTextContent(`Open a Security Onion case for the alert of ${RULE}.`);
  });
});

describe('the Dismiss question (WK-19)', () => {
  const WORDS = 'The press dismisses this recommended action. soc-ai records your name and the time. You can undo it.';

  it('names the true positive, and the focus starts on Cancel', async () => {
    mount(escalate);
    press(/^Dismiss: /);
    expect(confirm()).toHaveTextContent(`This investigation is a true positive. ${WORDS}`);
    expect(screen.getByRole('button', { name: /^Cancel/ })).toHaveFocus();
    await act(async () => {});
  });

  it.each(['false_positive', undefined] as const)('NEGATIVE CONTROL: names no true positive for %s', async (verdict) => {
    mount(escalate, { row: { id: 'INV-1', name: RULE, ranBy: 'scheduler', verdict } });
    press(/^Dismiss: /);
    expect(confirm()).toHaveTextContent(WORDS);
    expect(confirm()).not.toHaveTextContent('true positive');
    await act(async () => {});
  });
});

describe('the text of a comment (CI-31)', () => {
  const text = () => screen.getByTestId('comment-text');

  it('prints the text of the action on the row and in the confirm, with no read', () => {
    mount({ ...comment, commentText: TEXT });
    expect(text().textContent).toContain(TEXT);
    press(/^Add comment: /);
    expect(confirm()).toContainElement(text());
    expect(text()).toHaveTextContent('Text of the comment');
    expect(getActionScope).not.toHaveBeenCalled();
  });

  it('keeps the short row of Needs you, and prints the text in its confirm', () => {
    mount({ ...comment, commentText: TEXT }, { buttonsFirst: true });
    expect(screen.queryByTestId('comment-text')).toBeNull();
    press(/^Add comment: /);
    expect(confirm()).toContainElement(text());
  });

  it('reads the text when the action holds none, and holds the press until then', async () => {
    let answer: (s: unknown) => void = () => {};
    getActionScope.mockReturnValue(new Promise((r) => (answer = r)));
    mount(comment);
    press(/^Add comment: /);
    const write = screen.getByRole('button', { name: /^Add the comment/ });
    await waitFor(() => expect(getActionScope).toHaveBeenCalledWith('INV-1', 0));
    expect(write).toBeDisabled();
    await act(async () => answer({ scope: 'case', sentence: 'S.', held: 0, commentText: TEXT }));
    expect(confirm()).toContainElement(text());
    expect(text().textContent).toContain(TEXT);
    expect(write).toBeEnabled();
  });

  // A comment has no undo, and no surface showed its text.
  it.each([
    ['a failed read', () => Promise.reject(new Error('no answer'))],
    ['an answer with no text', () => Promise.resolve({ scope: 'case', sentence: 'S.', held: 0, commentText: null })],
  ])('sends no comment after %s, and opens the investigation in its place', async (_what, answer) => {
    getActionScope.mockImplementation(answer);
    mount(comment);
    press(/^Add comment: /);
    await waitFor(() => expect(confirm()).toHaveTextContent('soc-ai could not read the text of the comment.'));
    const write = screen.getByRole('button', { name: /^Add the comment/ });
    expect(write).toBeDisabled();
    fireEvent.click(write);
    expect(executeAction).not.toHaveBeenCalled();
    const link = screen.getByRole('link', { name: /^Open the investigation: / });
    expect(confirm()).toContainElement(link);
    expect(link).toHaveAttribute('href', '/investigation/INV-1');
  });

  it('reads the text again when the question opens again, and then takes the press', async () => {
    getActionScope.mockRejectedValueOnce(new Error('no answer'));
    mount(comment);
    press(/^Add comment: /);
    await screen.findByRole('link', { name: /^Open the investigation: / });
    press(/^Cancel/);
    getActionScope.mockResolvedValue({ scope: 'case', sentence: 'S.', held: 0, commentText: TEXT });
    press(/^Add comment: /);
    await waitFor(() => expect(confirm()).toContainElement(text()));
    expect(screen.queryByRole('link', { name: /^Open the investigation: / })).toBeNull();
    press(/^Add the comment/);
    await waitFor(() => expect(executeAction).toHaveBeenCalledTimes(1));
  });
});

// The rule button is not on the row when the press covers one alert, and its
// hover held the count of the alerts that stay open (AL-18).
describe('the alerts that an acknowledge of one alert leaves open (AL-18)', () => {
  const ack: WaitingAction = { ...escalate, type: 'ack', label: 'Acknowledge' };
  const scope = (held: number, kind: 'alert' | 'group' = 'alert') => ({
    tool: 'ack_alert', scope: kind, count: 1, hosts: 1, held, rangeLabel: '', sentence: 'S.',
  });
  const line = () => screen.queryByTestId('waiting-action-held');

  it.each([
    [1, 'soc-ai leaves 1 alert with a true positive or needs more info verdict open.'],
    [2, 'soc-ai leaves 2 alerts with a true positive or needs more info verdict open.'],
  ])('states %i held', async (held, text) => {
    getActionScope.mockResolvedValue(scope(held));
    mount(ack, { buttonsFirst: true });
    await waitFor(() => expect(line()).toHaveTextContent(text));
    expect(screen.queryByTestId('waiting-action-ack-rule')).toBeNull();
    expect(actionConfirmText(ack, RULE, scope(held) as never, 'idle')).toBe(
      `Acknowledge the alert of ${RULE} in Security Onion. ${text}`,
    );
  });

  it('NEGATIVE CONTROL: no held alert, and the scope of the rule, add no line', async () => {
    getActionScope.mockResolvedValue(scope(0));
    mount(ack);
    await waitFor(() => expect(screen.queryByTestId('waiting-action-ack-rule')).toBeNull());
    expect(line()).toBeNull();
    expect(actionConfirmText(ack, RULE, scope(0) as never, 'idle')).toBe(
      `Acknowledge the alert of ${RULE} in Security Onion.`,
    );
  });

  it('NEGATIVE CONTROL: the button of the rule keeps the count in its hover', async () => {
    getActionScope.mockResolvedValue(scope(2, 'group'));
    mount(ack);
    await waitFor(() => expect(screen.getByTestId('waiting-action-ack-rule')).toBeEnabled());
    expect(line()).toBeNull();
  });
});
