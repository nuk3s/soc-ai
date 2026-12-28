// The recommended action card (dogfood 2026-10-06). An ack states its scope
// before the click, and its two buttons write at once (bulk-chat round 2).
// Every other write and every dismissal asks for a confirm, a dismissal
// shows who and when with an undo. The negative controls: the first click
// of an escalate never writes, and Cancel writes nothing.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { RecommendedAction } from '../lib/types';

const getActionScope = vi.fn();
// The read of the Dismiss scope. The default answer: the investigation stays.
const getDismissScope = vi.fn();
const needsYouListeners = new Set<() => void>();
vi.mock('../lib/api', () => ({
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  onNeedsYouChanged: (listener: () => void) => {
    needsYouListeners.add(listener);
    return () => needsYouListeners.delete(listener);
  },
}));

import {
  ACK_COUNTING,
  ACK_COUNT_FAILED,
  ACK_RULE_COUNTING,
  ACK_RULE_LABEL,
  ACK_RULE_NOT_KNOWN,
  ACK_RULE_PLAIN,
  ActionCard,
  UNDO_DISMISSAL,
  clockTime,
  confirmLabel,
} from './ActionCard';
import { DISMISS_SCOPE_FAILED, DISMISS_SCOPE_READING } from '../lib/dismissScope';

const ack: RecommendedAction = { id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'Benign.' };
const esc: RecommendedAction = { id: 'a1', title: 'Escalate to case', tag: 'escalate', rationale: 'Bad.' };

const GROUP_SCOPE = {
  tool: 'ack_alert',
  scope: 'group',
  count: 9,
  hosts: 2,
  held: 0,
  rangeLabel: 'the last 7 days',
  sentence: 'Acknowledge 9 alerts of this rule from the last 7 days on 2 machines.',
};

function mount(action: RecommendedAction, over: Partial<Parameters<typeof ActionCard>[0]> = {}) {
  const props = {
    action,
    index: 0,
    invId: 'INV-1',
    onExecute: vi.fn(),
    onDismiss: vi.fn(),
    onUndoDismiss: vi.fn(),
    ...over,
  };
  render(<ActionCard {...props} />);
  return props;
}

const confirmDismiss = () => screen.getByRole('button', { name: /Confirm dismiss/ }) as HTMLButtonElement;

beforeEach(() => {
  needsYouListeners.clear();
  getDismissScope.mockReset();
  getDismissScope.mockResolvedValue({ leaves: [] });
});

describe('ActionCard', () => {
  // Bulk-chat round 2, owner decision B: the card asks no question before
  // an ack. Two buttons each write at once, and each label states what one
  // press writes. The scope line states the count before the click.
  it('states the ack scope before the click, and the rule button writes the group at once', async () => {
    getActionScope.mockResolvedValueOnce(GROUP_SCOPE);
    const p = mount(ack);
    await waitFor(() =>
      expect(screen.getByTestId('action-scope').textContent).toBe(GROUP_SCOPE.sentence),
    );
    const rule = screen.getByRole('button', { name: 'Acknowledge rule · 9 alerts' });
    // RU3f: no route removes an acknowledge, and the hover says so.
    expect(rule.title).toBe(`${GROUP_SCOPE.sentence} soc-ai has no undo for this write. Change it in Security Onion.`);
    fireEvent.click(rule);
    // The press carries the count of the label (review of the bar 2026-12-19).
    expect(p.onExecute).toHaveBeenCalledWith('group', { expected: 9 });
    // NEGATIVE CONTROL: no confirm opens.
    expect(screen.queryByTestId('action-confirm')).toBeNull();
  });

  it('writes the one alert at once from "Acknowledge this alert"', async () => {
    getActionScope.mockResolvedValueOnce(GROUP_SCOPE);
    const p = mount(ack);
    await waitFor(() => screen.getByText(GROUP_SCOPE.sentence));
    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge this alert' }));
    expect(p.onExecute).toHaveBeenCalledWith('alert');
    expect(screen.queryByTestId('action-confirm')).toBeNull();
  });

  it('says what an escalate does and writes nothing on Cancel', () => {
    getActionScope.mockClear();
    const p = mount(esc);
    expect(screen.getByTestId('action-scope').textContent).toBe(
      'Open one Security Onion case. soc-ai attaches the alerts of this rule on the same machines from the last 7 days. The next step states the count.',
    );
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(p.onExecute).not.toHaveBeenCalled();
    expect(screen.queryByTestId('action-confirm')).toBeNull();
    // An escalate needs no count from the server.
    expect(getActionScope).not.toHaveBeenCalled();
  });

  // Panel 1.6.2, M8. The case held one alert, and the other alerts of the rule
  // on the same machines stayed in the list.
  const PAIR = {
    tool: 'escalate_to_case',
    scope: 'alert',
    count: 1,
    hosts: null,
    held: 0,
    rangeLabel: '',
    sentence: 'Open one Security Onion case and attach 4 alerts of this rule on the same machines from the last 7 days.',
    pairAlerts: 3,
  };

  it('states the other alerts of the pair in the confirm, and the press attaches them', async () => {
    getActionScope.mockResolvedValueOnce(PAIR);
    const p = mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    const press = await screen.findByRole('button', { name: 'Open the case and attach 4 alerts' });
    expect(screen.getByTestId('action-confirm').textContent).toContain(PAIR.sentence);
    fireEvent.click(press);
    expect(p.onExecute).toHaveBeenCalledWith('group', { pairAlerts: 3 });
  });

  it('states an earlier escalate of the pair with no confirmed case, and keeps the press', async () => {
    const note = 'Security Onion did not confirm the case of an earlier escalate on the same machines.';
    getActionScope.mockResolvedValueOnce({ ...PAIR, pairAlerts: 0, sentence: 'Open one Security Onion case for this alert.', pairNote: note });
    const p = mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    expect((await screen.findByTestId('pair-note')).textContent).toBe(note);
    expect(screen.getByTestId('action-confirm')).toContainElement(screen.getByTestId('pair-note'));
    fireEvent.click(screen.getByRole('button', { name: 'Open the case' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  it('writes the one alert that it states when the read of the others fails', async () => {
    getActionScope.mockRejectedValueOnce(new Error('no answer'));
    const p = mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    await waitFor(() => expect(getActionScope).toHaveBeenCalled());
    expect(screen.getByTestId('action-confirm').textContent).toContain('Open one Security Onion case for this alert.');
    fireEvent.click(screen.getByRole('button', { name: 'Open the case' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  // Review 2026-11-13, D2. A true positive on a hunt finding showed Escalate
  // off. The escalate of a finding now opens a case from the finding, so the
  // card names the finding and the confirm states the same write.
  it('states the case of a finding and the alerts it attaches, from the server', async () => {
    const sentence =
      'Open one Security Onion case for this finding. soc-ai attaches 3 alerts that the finding cites. Security Onion marks each attached alert escalated and acknowledged. soc-ai skips 2 alerts that the finding cites.';
    getActionScope.mockResolvedValueOnce({
      tool: 'escalate_to_case',
      scope: 'finding',
      count: 3,
      hosts: null,
      held: 2,
      rangeLabel: '',
      sentence,
    });
    const p = mount(esc, { findingCase: true });
    await waitFor(() => expect(screen.getByTestId('action-scope').textContent).toBe(sentence));
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    expect(p.onExecute).not.toHaveBeenCalled();
    expect(screen.getByTestId('action-confirm').textContent).toContain(
      `This writes to Security Onion. ${sentence}`,
    );
    // The button states the effect: one case, and three alerts.
    fireEvent.click(screen.getByRole('button', { name: 'Open the case and attach 3 alerts' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  // A create that failed with a 5xx left the finding with no recorded result,
  // and each press was refused for good. The blocked state now has one
  // control, Try again, behind a confirm that says to look in Cases first.
  it('offers Try again only when an earlier press has no result', async () => {
    const blocked = {
      tool: 'escalate_to_case',
      scope: 'finding' as const,
      count: 0,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'An earlier press started a Security Onion case for this finding, and soc-ai has no record of the result.',
      retry: true,
      retrySentence: 'Look at the Cases page of Security Onion first. Press Try again only if no case has the title "T".',
    };
    getActionScope.mockResolvedValueOnce(blocked);
    const p = mount(esc, { findingCase: true });
    await waitFor(() => expect(screen.getByTestId('action-scope').textContent).toBe(blocked.sentence));
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    // The first click writes nothing. The confirm says to look first.
    expect(p.onExecute).not.toHaveBeenCalled();
    const confirm = screen.getByTestId('action-confirm');
    expect(confirm.textContent).toContain(blocked.retrySentence);
    fireEvent.click(within(confirm).getByRole('button', { name: 'Try again' }));
    expect(p.onExecute).toHaveBeenCalledWith('group', { retry: true });
  });

  it('offers no Try again on a finding with no blocked press', async () => {
    getActionScope.mockResolvedValueOnce({
      tool: 'escalate_to_case',
      scope: 'finding',
      count: 1,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'Open one Security Onion case for this finding. soc-ai attaches 1 alert that the finding cites.',
      retry: false,
    });
    const p = mount(esc, { findingCase: true });
    await waitFor(() => screen.getByText(/attaches 1 alert/));
    expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Open the case and attach 1 alert' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  it('names the finding while the server counts, and when it cannot count', async () => {
    getActionScope.mockRejectedValueOnce(new Error('grid down'));
    mount(esc, { findingCase: true });
    expect(screen.getByTestId('action-scope').textContent).toContain(
      'Open one Security Onion case for this finding.',
    );
    await waitFor(() =>
      expect(screen.getByTestId('action-scope').textContent).toBe(
        'Open one Security Onion case for this finding. soc-ai could not count the alerts that the case attaches.',
      ),
    );
  });

  it('labels the case of a finding by the count of the server', () => {
    const finding = { tool: 'escalate_to_case', scope: 'finding' as const, hosts: null, held: 0, rangeLabel: '', sentence: 's' };
    expect(confirmLabel('escalate', { ...finding, count: 1 })).toBe('Open the case and attach 1 alert');
    expect(confirmLabel('escalate', { ...finding, count: 0 })).toBe('Open the case');
    expect(confirmLabel('escalate', null)).toBe('Open the case');
  });

  // Negative control: the acknowledge of a finding stays off, with the
  // reason of the server.
  it('keeps the acknowledge of a finding off', () => {
    const blocked = { ...ack, blockedReason: 'A promoted finding has no Security Onion alert to act on.' };
    mount(blocked, { findingCase: true });
    expect(screen.getByTestId('action-blocked').textContent).toBe(blocked.blockedReason);
    // A blocked write is no button: the reason states it (shell-f1).
    expect(screen.queryByRole('button', { name: /^Acknowledge$/ })).toBeNull();
  });

  it('confirms a dismissal before it stores it', async () => {
    const p = mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    expect(p.onDismiss).not.toHaveBeenCalled();
    expect(screen.getByTestId('dismiss-confirm').textContent).toContain('You can undo it.');
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    // NEGATIVE CONTROL: the server states no queue effect, and the confirm adds none.
    expect(screen.queryByTestId('dismiss-scope')).toBeNull();
    expect(screen.getByTestId('dismiss-confirm').textContent).not.toContain('leaves Needs you');
    fireEvent.click(confirmDismiss());
    expect(p.onDismiss).toHaveBeenCalledTimes(1);
  });

  // The range walk of 2026-11-22 (w4): the Dismiss took the true positive out
  // of Needs you, and the confirm did not say so. The confirm asks the server
  // when it opens: a flag of the loaded page was stale after one press (X3).
  it('reads the scope when the confirm opens, holds the press, then states the leave', async () => {
    let answer: (scope: { leaves: string[] }) => void = () => {};
    getDismissScope.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    const p = mount(esc, { index: 2 });
    // The card asks nothing before the press on Dismiss.
    expect(getDismissScope).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    expect(getDismissScope).toHaveBeenCalledWith([{ id: 'INV-1', index: 2 }]);
    // The answer is on its way: the confirm says so and holds the press.
    expect(screen.getByTestId('dismiss-scope').textContent).toContain(DISMISS_SCOPE_READING);
    expect(confirmDismiss().disabled).toBe(true);
    fireEvent.click(confirmDismiss());
    expect(p.onDismiss).not.toHaveBeenCalled();
    await act(async () => answer({ leaves: ['INV-1'] }));
    expect(screen.getByTestId('dismiss-confirm').textContent).toContain(
      'You can undo it. The investigation leaves Needs you.',
    );
    fireEvent.click(confirmDismiss());
    expect(p.onDismiss).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: the leave of another investigation adds no sentence', async () => {
    getDismissScope.mockResolvedValueOnce({ leaves: ['INV-2'] });
    mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    expect(screen.queryByTestId('dismiss-scope')).toBeNull();
  });

  it('states a failed read of the scope and holds the press no longer', async () => {
    getDismissScope.mockRejectedValueOnce(new Error('The request did not return in 20 s.'));
    const p = mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    expect(screen.getByTestId('dismiss-scope').textContent).toContain(DISMISS_SCOPE_FAILED);
    expect(screen.getByTestId('dismiss-confirm').textContent).not.toContain('leaves Needs you');
    fireEvent.click(confirmDismiss());
    expect(p.onDismiss).toHaveBeenCalledTimes(1);
  });

  it('reads the scope again at each open and when Needs you changes', async () => {
    getDismissScope.mockResolvedValueOnce({ leaves: [] });
    mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    expect(screen.queryByTestId('dismiss-scope')).toBeNull();
    // A write of this tab changes Needs you while the confirm is open.
    getDismissScope.mockResolvedValueOnce({ leaves: ['INV-1'] });
    act(() => needsYouListeners.forEach((listener) => listener()));
    expect(confirmDismiss().disabled).toBe(true);
    await waitFor(() =>
      expect(screen.getByTestId('dismiss-scope').textContent).toContain('The investigation leaves Needs you.'),
    );
    // A closed confirm listens no more, and the next open asks again.
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(needsYouListeners.size).toBe(0);
    getDismissScope.mockResolvedValueOnce({ leaves: [] });
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    // The answer of the earlier open is no answer for this one.
    expect(screen.getByTestId('dismiss-scope').textContent).toContain(DISMISS_SCOPE_READING);
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    expect(screen.queryByTestId('dismiss-scope')).toBeNull();
    expect(getDismissScope).toHaveBeenCalledTimes(3);
  });

  it('shows who dismissed and when, with an undo', () => {
    const at = '2026-10-06T11:09:00+00:00';
    const p = mount(esc, { dismissal: { by: 'alice', at } });
    expect(screen.getByTestId('action-dismissed').textContent).toContain(
      `Dismissed by alice at ${clockTime(at)}.`,
    );
    fireEvent.click(screen.getByRole('button', { name: /Undo/ }));
    expect(p.onUndoDismiss).toHaveBeenCalledTimes(1);
    // A dismissed card offers no write.
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
  });

  it('offers no button when a newer run replaced the run, and states the reason', () => {
    mount(esc, { lockedReason: 'A newer investigation replaced this one.' });
    // The record states the reason in a neutral line, with no dimmed
    // primary under it (triage-f2).
    expect(screen.getByTestId('action-locked').textContent).toBe('A newer investigation replaced this one.');
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Dismiss/ })).toBeNull();
  });

  // Dogfood 2026-10-19, R1-I1 follow-up. The card and the row of the
  // pending-action list read one server rule (analyst_verdict_block), and
  // the card shows the reason the server states.
  it('turns the write off and states the reason when it acts against an analyst verdict', () => {
    const reason =
      'ana set the verdict of this alert to false positive. This run reached true positive. Override the verdict of this run to act.';
    const p = mount({ ...esc, blockedReason: reason });
    // The write is no button. The reason line states why (shell-f1).
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(reason);
    expect(screen.queryByTestId('action-confirm')).toBeNull();
    expect(p.onExecute).not.toHaveBeenCalled();
    // Dismiss writes nothing to Security Onion. It stays on.
    expect(screen.getByRole('button', { name: /Dismiss/ })).toBeEnabled();
  });

  it('does not count the alerts of an ack that the rule turns off', () => {
    getActionScope.mockClear();
    mount({
      ...ack,
      blockedReason:
        'ana set the verdict of this alert to true positive. soc-ai does not acknowledge an alert with that verdict.',
    });
    expect(screen.queryByRole('button', { name: /^Acknowledge$/ })).toBeNull();
    expect(getActionScope).not.toHaveBeenCalled();
  });

  // Review 2026-12-05, triage-f2: one primary at most in the block. The
  // page draws the write of an action that waits on no one as secondary.
  it('draws the write as a secondary button when the card is not the primary', () => {
    mount(esc, { primary: false });
    const write = screen.getByRole('button', { name: /Escalate to case/ });
    expect(write).toBeEnabled();
    expect(write).toHaveAttribute('data-variant', 'secondary');
  });

  it('NEGATIVE CONTROL: the card is the primary by default', () => {
    mount(esc);
    expect(screen.getByRole('button', { name: /Escalate to case/ })).toHaveAttribute('data-variant', 'primary');
  });

  it('NEGATIVE CONTROL: no reason from the server keeps the write on', () => {
    mount({ ...esc, blockedReason: null });
    expect(screen.getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    expect(screen.queryByTestId('action-blocked')).toBeNull();
  });

  it('falls back to a plain sentence when the count does not arrive', async () => {
    getActionScope.mockRejectedValueOnce(new Error('down'));
    await act(async () => {
      mount(ack);
    });
    await waitFor(() =>
      expect(screen.getByTestId('action-scope').textContent).toContain(
        'soc-ai could not count the alerts.',
      ),
    );
  });

  // Verify 2026-10-20, V3-N2. The alert of the range was on two cases, and
  // the card said "Open one Security Onion case for this alert.". The execute
  // route then opened no case. The card names and links each case, like the
  // Alerts escalate confirm.
  const CASES = [
    { id: 'case-a', url: 'https://so.example/#/case/case-a' },
    { id: 'case-b', url: 'https://so.example/#/case/case-b' },
  ];

  it('names and links each case the alert is already on, and offers no write', () => {
    mount({ ...esc, waits: false }, { cases: CASES, casesComplete: true });
    const line = screen.getByTestId('action-cases');
    expect(line.textContent).toBe('The alert is already on cases case-a, case-b.');
    expect(screen.getByRole('link', { name: 'case-a' })).toHaveAttribute(
      'href',
      'https://so.example/#/case/case-a',
    );
    expect(screen.getByRole('link', { name: 'case-b' })).toHaveAttribute(
      'href',
      'https://so.example/#/case/case-b',
    );
    // Panel 1.6.2, M8: the escalate is done, so the card names no press.
    expect(screen.queryByRole('button', { name: /Escalate to case|Record as done/ })).toBeNull();
    expect(screen.queryByTestId('action-scope')).toBeNull();
    // The action waits on no one, so the card holds no Dismiss (CI-28).
    expect(screen.queryByRole('button', { name: /Dismiss/ })).toBeNull();
  });

  it('records an escalate that still waits as done, with no case', () => {
    // Only the grid names the case. Needs you reads no grid, so the action
    // waits there, and the card keeps the step that ends the wait.
    const p = mount({ ...esc, waits: true }, { cases: CASES, casesComplete: true });
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.getByTestId('action-scope').textContent).toBe(
      'soc-ai opens no second case. The press records this action as done.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Record as done' }));
    const confirm = screen.getByTestId('action-confirm');
    // The press writes nothing to Security Onion, so the confirm says no write.
    expect(confirm.textContent).not.toContain('This writes to Security Onion.');
    // NEGATIVE CONTROL (RU3f): a press that writes nothing states no undo.
    expect(screen.queryByTestId('action-no-undo')).toBeNull();
    expect(confirm.textContent).toContain('The alert is already on cases case-a, case-b.');
    fireEvent.click(screen.getByRole('button', { name: 'Record as done' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  it('says found for a case list the grid did not confirm', () => {
    mount(esc, { cases: CASES.slice(0, 1), casesComplete: false });
    expect(screen.getByTestId('action-cases').textContent).toBe(
      'soc-ai found the alert on case case-a.',
    );
  });

  it('names the cases beside the reason when the write is off', () => {
    const reason =
      'A promoted lead uses this document as its anchor. The document is not a Security Onion alert.';
    mount({ ...esc, blockedReason: reason }, { cases: CASES, casesComplete: true });
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.getByTestId('action-blocked').textContent).toBe(reason);
    expect(screen.getByTestId('action-cases').textContent).toBe(
      'The alert is already on cases case-a, case-b.',
    );
  });

  it('names the case of another alert of the pair, and keeps the write', () => {
    const p = mount(esc, { pairCases: CASES.slice(0, 1) });
    expect(screen.getByTestId('pair-cases').textContent).toBe(
      'Another alert of this rule on the same machines is on case case-a.',
    );
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    const confirm = screen.getByTestId('action-confirm');
    expect(within(confirm).getByTestId('pair-cases')).toBeTruthy();
    expect(screen.getAllByTestId('pair-cases')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Open the case' }));
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  it('NEGATIVE CONTROL: the case of the alert itself comes before the case of the pair', () => {
    mount(esc, { cases: CASES, casesComplete: true, pairCases: CASES });
    expect(screen.queryByTestId('pair-cases')).toBeNull();
  });

  it('NEGATIVE CONTROL: an ack names no case', () => {
    getActionScope.mockResolvedValueOnce(GROUP_SCOPE);
    mount(ack, { cases: CASES, casesComplete: true });
    expect(screen.queryByTestId('action-cases')).toBeNull();
  });

  it('asks to dismiss a recommended action', () => {
    mount(esc);
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/ }));
    expect(screen.getByTestId('dismiss-confirm').textContent).toContain(
      'The press dismisses this recommended action. soc-ai records your name and the time. You can undo it.',
    );
  });

  it('labels the confirm with the count', () => {
    expect(confirmLabel('ack', { ...GROUP_SCOPE, scope: 'group', count: 1 })).toBe('Acknowledge 1 alert');
    expect(confirmLabel('ack', null)).toBe(ACK_RULE_LABEL);
    // The grid did not answer the group read: no count, the alerts of the rule.
    expect(confirmLabel('ack', { ...GROUP_SCOPE, scope: 'group', count: null })).toBe(ACK_RULE_LABEL);
    expect(confirmLabel('ack', { ...GROUP_SCOPE, scope: 'alert', count: 1 })).toBe('Acknowledge this alert');
    expect(confirmLabel('escalate', null)).toBe('Open the case');
  });
});

describe('ActionCard campaign note', () => {
  // A campaign holds the investigation: the analyst decides once, on the
  // campaign. The write stays executable in part A.
  const held = {
    id: 7,
    title: 'actor-a against web-1',
    status: 'open' as const,
    stage: 'action' as const,
    differs: false,
    decision: null,
    waitsSince: '2026-10-24T00:40:00Z',
  };
  const routed = (action: RecommendedAction, campaign: typeof held | Omit<typeof held, 'decision' | 'waitsSince'>) => {
    const props = { action, index: 0, invId: 'INV-1', onExecute: vi.fn(), onDismiss: vi.fn(), onUndoDismiss: vi.fn(), campaign };
    render(
      <MemoryRouter>
        <ActionCard {...props} />
      </MemoryRouter>,
    );
  };

  it('names the campaign and sends the analyst to it, and keeps the write', () => {
    routed(esc, held);
    const note = screen.getByTestId('action-campaign');
    expect(note).toHaveTextContent('Part of the campaign actor-a against web-1. Decide on the campaign.');
    expect(within(note).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    expect(screen.getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
  });

  it('states no note for a verdict that differs, nor for a server with no decision field', () => {
    // NEGATIVE CONTROL. A verdict that differs waits under its own rules.
    routed(esc, { ...held, differs: true });
    expect(screen.queryByTestId('action-campaign')).toBeNull();
  });

  it('states no note for a link of an older server', () => {
    const { decision: _d, waitsSince: _w, ...older } = held;
    routed(esc, older);
    expect(screen.queryByTestId('action-campaign')).toBeNull();
  });

  // The server sends the note of the campaign too. The card builds the same
  // sentence with the link, so it states the note once.
  const noted: RecommendedAction = {
    ...esc,
    noteCode: 'campaign',
    note: 'Part of the campaign actor-a against web-1. Decide on the campaign.',
    noteHref: '/campaigns/7',
  };

  it('states the campaign note of the server once', () => {
    routed(noted, held);
    expect(screen.getAllByText(/Decide on the campaign\./)).toHaveLength(1);
    expect(screen.queryByTestId('action-note')).toBeNull();
  });

  it('states the server note as plain text when the card builds no sentence for it', () => {
    // A link of an older server: the card builds no campaign sentence.
    const { decision: _d, waitsSince: _w, ...older } = held;
    routed(noted, older);
    expect(screen.getByTestId('action-note')).toHaveTextContent(
      'Part of the campaign actor-a against web-1. Decide on the campaign.',
    );
  });

  it('states the note of a code that the console does not know as plain text', () => {
    routed({ ...esc, noteCode: 'authorization', note: 'An authorization covers this action.', noteHref: null }, {
      ...held,
      differs: true,
    });
    const note = screen.getByTestId('action-note');
    expect(note).toHaveTextContent('An authorization covers this action.');
    expect(within(note).queryByRole('link')).toBeNull();
    expect(screen.queryByTestId('action-campaign')).toBeNull();
  });

  // NEGATIVE CONTROL. An action with no note states none.
  it('states no note for an action with no note', () => {
    routed(esc, { ...held, differs: true });
    expect(screen.queryByTestId('action-note')).toBeNull();
  });
});

describe('ActionCard case on the campaign', () => {
  // A campaign holds the investigation: its one case opens on the campaign.
  // The server blocks the Escalate of the investigation with the code campaign.
  const held = {
    id: 7,
    title: 'actor-a against web-1',
    status: 'open' as const,
    stage: 'action' as const,
    differs: false,
    decision: null,
    waitsSince: '2026-10-24T00:40:00Z',
  };
  const blocked: RecommendedAction = {
    ...esc,
    blockedReason: 'Open the case on the campaign.',
    noteCode: 'campaign',
    note: 'Part of the campaign actor-a against web-1. Decide on the campaign.',
    noteHref: '/campaigns/7',
  };
  const routed = (action: RecommendedAction, campaign: object | null) => {
    const props = {
      action,
      index: 0,
      invId: 'INV-1',
      onExecute: vi.fn(),
      onDismiss: vi.fn(),
      onUndoDismiss: vi.fn(),
      campaign: campaign as typeof held | null,
    };
    render(
      <MemoryRouter>
        <ActionCard {...props} />
      </MemoryRouter>,
    );
    return props;
  };

  it('reads Open the case on the campaign with the link, and the Escalate is no button', () => {
    const { onExecute } = routed(blocked, held);
    const line = screen.getByTestId('action-campaign-case');
    expect(line).toHaveTextContent('Part of the campaign actor-a against web-1. Open the case on the campaign.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    // The card states the case once, and no second campaign note.
    expect(screen.getAllByText(/Open the case on the campaign\./)).toHaveLength(1);
    expect(screen.queryByTestId('action-blocked')).toBeNull();
    expect(screen.queryByTestId('action-campaign')).toBeNull();
    expect(screen.queryByTestId('action-note')).toBeNull();
    // The card offers no write, so it states no scope of one.
    expect(screen.queryByTestId('action-scope')).toBeNull();
    // Dismiss writes nothing to Security Onion, so it stays.
    expect(screen.getByRole('button', { name: /Dismiss/ })).toBeEnabled();
    expect(onExecute).not.toHaveBeenCalled();
    const text = screen.getByTestId('action-card-0').textContent ?? '';
    expect(text).not.toMatch(/\b(runs?|members?|kinds?)\b/i);
  });

  it('reads the decision of a closed campaign with the link, and asks for nothing (OW4)', () => {
    const closed = { ...held, decision: 'closed' as const, decidedAt: '2026-11-15T14:02:00Z', waitsSince: null };
    routed(blocked, closed);
    const line = screen.getByTestId('action-campaign-case');
    expect(line).toHaveTextContent(
      'Part of the campaign actor-a against web-1. The analyst closed the campaign on 2026-11-15 14:02 UTC. No action waits.',
    );
    expect(line).not.toHaveTextContent('Open the case on the campaign.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
  });

  it('reads the decision on the note of another action of a decided campaign', () => {
    getActionScope.mockResolvedValue(GROUP_SCOPE);
    const decided = { ...held, decision: 'case' as const, decidedAt: '2026-11-15T14:02:00Z', waitsSince: null };
    routed(ack, decided);
    expect(screen.getByTestId('action-campaign')).toHaveTextContent(
      'Part of the campaign actor-a against web-1. The analyst opened a case for the campaign on 2026-11-15 14:02 UTC. No action waits.',
    );
  });

  it('uses the link of the server when the card has no campaign link', () => {
    const { decision: _d, waitsSince: _w, ...older } = held;
    routed(blocked, older);
    const line = screen.getByTestId('action-campaign-case');
    expect(line).toHaveTextContent('Open the case on the campaign.');
    expect(within(line).getByRole('link', { name: 'Open the campaign' })).toHaveAttribute('href', '/campaigns/7');
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
  });

  it('keeps the Escalate of an investigation in no campaign', () => {
    // NEGATIVE CONTROL: no campaign, no block, a button that writes.
    routed(esc, null);
    expect(screen.queryByTestId('action-campaign-case')).toBeNull();
    expect(screen.getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
  });

  it('keeps a block of another rule as its reason, with Dismiss', () => {
    // NEGATIVE CONTROL: a verdict that differs waits under its own rules.
    routed({ ...esc, blockedReason: 'An analyst set the verdict to false positive.' }, { ...held, differs: true });
    expect(screen.queryByTestId('action-campaign-case')).toBeNull();
    expect(screen.queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(screen.getByRole('button', { name: /Dismiss/ })).toBeEnabled();
    expect(screen.getByTestId('action-blocked')).toHaveTextContent('An analyst set the verdict to false positive.');
  });

  it('keeps the acknowledge of a held investigation a button', () => {
    getActionScope.mockResolvedValue(GROUP_SCOPE);
    routed({ ...ack, noteCode: 'campaign', note: blocked.note, noteHref: '/campaigns/7' }, held);
    expect(screen.queryByTestId('action-campaign-case')).toBeNull();
    expect(screen.getByRole('button', { name: 'Acknowledge this alert' })).toBeEnabled();
  });
});

// Review of the design refresh, N3, and the rule of the queue row (R22). The
// confirm of an ack read "Acknowledge this alert" while soc-ai counted the
// alerts and when the count failed. The press sent the group scope, and
// Security Onion acknowledged the alerts of the rule. A label states what the
// press writes. Bulk-chat round 2: the two buttons state it with no confirm.
describe('the ack buttons of a card with no count', () => {
  const press = () => within(screen.getByTestId('action-confirm')).getAllByRole('button')[0];
  const rule = () => screen.getByTestId('action-ack-rule') as HTMLButtonElement;
  const one = () => screen.getByTestId('action-ack-alert') as HTMLButtonElement;
  const ALERT_SCOPE = { ...GROUP_SCOPE, scope: 'alert', count: 1, hosts: 1, sentence: 'Acknowledge this alert in Security Onion.' };
  const UNREAD_SCOPE = { ...GROUP_SCOPE, scope: 'group', count: null, hosts: null, sentence: ACK_COUNT_FAILED };

  it('holds the rule button while soc-ai counts the alerts, and the alert button writes', async () => {
    let answer: (s: unknown) => void = () => {};
    getActionScope.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    const p = mount(ack);
    expect(screen.getByTestId('action-scope')).toHaveTextContent(ACK_COUNTING);
    expect(rule()).toHaveTextContent(ACK_RULE_COUNTING);
    expect(rule()).toBeDisabled();
    fireEvent.click(rule());
    expect(p.onExecute).not.toHaveBeenCalled();
    await act(async () => answer(GROUP_SCOPE));
    expect(rule()).toBeEnabled();
    expect(rule()).toHaveTextContent('Acknowledge rule · 9 alerts');
    fireEvent.click(one());
    expect(p.onExecute).toHaveBeenCalledWith('alert');
  });

  // Review of the bar 2026-12-19, finding 3: the press sends the count of the
  // label, and the server writes nothing when its plan holds another count.
  it('sends the count of the rule button with the press', async () => {
    getActionScope.mockResolvedValueOnce(GROUP_SCOPE);
    const p = mount(ack);
    await waitFor(() => expect(rule()).toHaveTextContent('Acknowledge rule · 9 alerts'));
    fireEvent.click(rule());
    expect(p.onExecute).toHaveBeenCalledWith('group', { expected: 9 });
    // NEGATIVE CONTROL: the alert button sends no count.
    fireEvent.click(one());
    expect(p.onExecute).toHaveBeenLastCalledWith('alert');
  });

  // Review of the bar 2026-12-19, finding 6: a card that cannot write read no
  // scope, and its rule button stated "counting alerts" with no end.
  it('shows the plain rule button, off, with the reason, on a card that cannot write', async () => {
    getActionScope.mockClear();
    getActionScope.mockResolvedValue(GROUP_SCOPE);
    mount(ack, { disabledReason: 'The demo changes no record.' });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(rule().textContent).toBe(ACK_RULE_PLAIN);
    expect(rule()).toBeDisabled();
    expect(rule().title).toBe('The demo changes no record.');
    expect(screen.queryByText(/counting alerts/)).toBeNull();
    expect(getActionScope).not.toHaveBeenCalled();
  });

  // Range, 2026-12-21, ACK2-1: the grid no longer held the alert, and the
  // card offered "Acknowledge this alert". A press sent the write of 365 days.
  it('offers no write for an alert that the grid no longer holds', async () => {
    const gone = 'The grid no longer holds this alert. soc-ai cannot acknowledge it.';
    getActionScope.mockResolvedValueOnce({ ...ALERT_SCOPE, count: 0, sentence: gone, alertGone: true });
    const p = mount(ack);
    await waitFor(() => expect(screen.getByTestId('action-scope')).toHaveTextContent(gone));
    expect(one()).toBeDisabled();
    expect(one().title).toBe(gone);
    fireEvent.click(one());
    expect(p.onExecute).not.toHaveBeenCalled();
  });

  it('keeps the alert button for an alert of one alert scope that the grid holds', async () => {
    // NEGATIVE CONTROL: a scope of one alert with no gone mark writes.
    getActionScope.mockResolvedValueOnce(ALERT_SCOPE);
    const p = mount(ack);
    await waitFor(() => expect(screen.getByTestId('action-scope')).toHaveTextContent(ALERT_SCOPE.sentence));
    expect(one()).toBeEnabled();
    fireEvent.click(one());
    expect(p.onExecute).toHaveBeenCalledWith('alert');
  });

  it('states that the count is not known when the read fails, and the rule press writes the group', async () => {
    getActionScope.mockRejectedValueOnce(new Error('grid down'));
    const p = mount(ack);
    await waitFor(() => expect(screen.getByTestId('action-scope')).toHaveTextContent(ACK_COUNT_FAILED));
    expect(rule()).toHaveTextContent(ACK_RULE_NOT_KNOWN);
    expect(rule()).toBeEnabled();
    fireEvent.click(rule());
    expect(p.onExecute).toHaveBeenCalledWith('group');
    fireEvent.click(one());
    expect(p.onExecute).toHaveBeenLastCalledWith('alert');
  });

  // Owner decision 2026-11-23. The grid did not answer the group read. The
  // press plans the group again and can acknowledge the alerts of the rule.
  it('states that the count is not known when the grid did not answer the group read', async () => {
    getActionScope.mockResolvedValueOnce(UNREAD_SCOPE);
    const p = mount(ack);
    await waitFor(() => expect(screen.getByTestId('action-scope')).toHaveTextContent(ACK_COUNT_FAILED));
    expect(rule()).toHaveTextContent(ACK_RULE_NOT_KNOWN);
    fireEvent.click(rule());
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });

  // backend tests/test_dogfood_20261006_investigation.py pins the same words
  // for _ACK_GROUP_UNREAD. The two sides stay the same.
  it('keeps the words of the server for a failed count', () => {
    expect(ACK_COUNT_FAILED).toBe(
      'soc-ai could not count the alerts. The acknowledge covers the unacknowledged alerts of this rule from the last 7 days. If the grid does not answer again, the acknowledge covers this alert only.',
    );
  });

  it('NEGATIVE CONTROL: an ack of one alert shows the alert button only', async () => {
    getActionScope.mockResolvedValueOnce(ALERT_SCOPE);
    const p = mount(ack);
    await waitFor(() => expect(screen.getByTestId('action-scope')).toHaveTextContent(ALERT_SCOPE.sentence));
    expect(screen.queryByTestId('action-ack-rule')).toBeNull();
    expect(one().getAttribute('data-variant')).toBe('primary');
    fireEvent.click(one());
    expect(p.onExecute).toHaveBeenCalledWith('alert');
  });

  it('NEGATIVE CONTROL: a request of the chat opens no confirm for an ack', async () => {
    getActionScope.mockResolvedValueOnce(GROUP_SCOPE);
    mount(ack, { confirmRequest: 1 });
    await waitFor(() => expect(rule()).toHaveTextContent('Acknowledge rule · 9 alerts'));
    expect(screen.queryByTestId('action-confirm')).toBeNull();
  });

  it('NEGATIVE CONTROL: an escalate holds no press while nothing counts', () => {
    const p = mount({ ...esc, blockedReason: null });
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    expect(press()).toBeEnabled();
    expect(press()).toHaveTextContent('Open the case');
    fireEvent.click(press());
    expect(p.onExecute).toHaveBeenCalledWith('group');
  });
});

// decide-x11: the card stated a dismissal in its own style, with the undo
// "Undo". Needs you states the same dismissal through the receipt, with the
// undo "Undo the dismissal".
describe('the dismissed action card (decide-x11)', () => {
  const at = '2026-10-06T11:09:00+00:00';

  it('states the dismissal through the receipt, with the undo words of Needs you', async () => {
    const p = mount(esc, { dismissal: { by: 'alice', at } });
    const line = screen.getByTestId('action-dismissed');
    expect(line).toHaveAttribute('role', 'note');
    expect(line.textContent).toContain(`Dismissed by alice at ${clockTime(at)}.`);
    expect(line.textContent).not.toContain('\u2715');
    const undo = within(line).getByRole('button', { name: UNDO_DISMISSAL });
    expect(UNDO_DISMISSAL).toBe('Undo the dismissal');
    expect(undo).toBeEnabled();
    fireEvent.click(undo);
    await waitFor(() => expect(p.onUndoDismiss).toHaveBeenCalledTimes(1));
  });

  it('holds the undo while the write runs', () => {
    // NEGATIVE CONTROL: the receipt keeps the guards of the old button.
    mount(esc, { dismissal: { by: 'alice', at }, decision: 'dismissing' });
    expect(screen.getByRole('button', { name: UNDO_DISMISSAL })).toBeDisabled();
  });

  it('offers no write to a locked card, and names the lock on the undo', () => {
    const p = mount(esc, { dismissal: { by: 'alice', at }, lockedReason: 'A newer investigation replaced this one.' });
    const undo = screen.getByRole('button', { name: UNDO_DISMISSAL });
    expect(undo).toBeDisabled();
    expect(undo).toHaveAttribute('title', 'A newer investigation replaced this one.');
    fireEvent.click(undo);
    expect(p.onUndoDismiss).not.toHaveBeenCalled();
  });
});
