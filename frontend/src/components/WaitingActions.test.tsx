// The write and Dismiss on a row of the pending-action list (dogfood
// 2026-10-19, R1-I1). The needs-you line opens the list of the runs with a
// waiting action. The analyst opened each run to act and came back: two page
// changes per run. The row now offers the action in place, through the same
// client functions and routes as the action card.
//
// The negative controls: the first click never writes, Cancel and Escape
// write nothing, a replay row offers no write even when the server flag
// says it may, and a failed write keeps the row.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ONE_ALERT_MARK } from '../lib/escalateScope';
import { DEMO_ACTION_NOTE, DEMO_ESCALATE_RESULT, DEMO_LIST_NOTE, DemoListNote, DemoProvider } from '../lib/demo';
import { ToastProvider } from '../lib/toast';
import type { InvestigationRow, WaitingAction } from '../lib/types';

const executeAction = vi.hoisted(() => vi.fn());
const dismissAction = vi.hoisted(() => vi.fn());
const restoreAction = vi.hoisted(() => vi.fn());
const getActionScope = vi.hoisted(() => vi.fn());
// The read of the Dismiss scope. The default answer: the investigation stays.
const getDismissScope = vi.hoisted(() => vi.fn());
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  executeAction,
  dismissAction,
  restoreAction,
  getActionScope,
  getDismissScope,
}));

import { ApiError, emitNeedsYouChanged } from '../lib/api';
import { DISMISS_LEAVES_TEXT, DISMISS_SCOPE_FAILED, DISMISS_SCOPE_READING } from '../lib/dismissScope';
import { NO_UNDO } from '../lib/writeWords';
import {
  ACK_COUNTING,
  ACK_COUNT_FAILED,
  ACK_RULE_COUNTING,
  ACK_RULE_NOT_KNOWN,
  ACK_RULE_PLAIN,
  ACK_RULE_WINDOW,
  ACTION_VERB,
  FINDING_CASE_COUNTING,
  FINDING_CASE_COUNT_FAILED,
} from './ActionCard';
import {
  BLOCKED_CASE_ROW,
  RESULT_OPEN_INVESTIGATION,
  WaitingActionLine,
  WaitingActions,
  actionConfirmText,
  actionTargetText,
  consequenceText,
  withoutDocIds,
  dismissedByWords,
} from './WaitingActions';
import { rationaleWithoutAnyOverride } from './ActionCard';
import { onRow } from '../test/rowNames';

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

const ack: WaitingAction = {
  ...escalate,
  id: 'a1',
  index: 1,
  type: 'ack',
  label: 'Acknowledge',
  rationale: 'Close the noise of this rule.',
};

const comment: WaitingAction = {
  ...escalate,
  id: 'a2',
  index: 2,
  type: 'comment',
  label: 'Add comment',
  target: 'case-7',
  targetType: 'case',
  rationale: 'Add the second beacon to the case.',
};

const row = (over: Partial<InvestigationRow> = {}): InvestigationRow => ({
  id: 'INV-1',
  name: RULE,
  kind: 'suricata',
  verdict: 'true_positive',
  conf: 0.8,
  host: '192.0.2.10',
  dst: '198.51.100.7',
  status: 'complete',
  when: '2h',
  ranBy: 'scheduler',
  pendingActions: 1,
  waitingActions: [escalate],
  ...over,
});

function mount(r: InvestigationRow, opts: { demo?: boolean } = {}) {
  const onDone = vi.fn();
  const onRestored = vi.fn();
  render(
    <MemoryRouter>
      <DemoProvider demo={opts.demo ?? false}>
        <ToastProvider>
          <WaitingActions row={r} onDone={onDone} onRestored={onRestored} />
        </ToastProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
  return { onDone, onRestored };
}

beforeEach(() => {
  executeAction.mockReset();
  dismissAction.mockReset();
  restoreAction.mockReset();
  getActionScope.mockReset();
  getDismissScope.mockReset();
  getDismissScope.mockResolvedValue({ leaves: [] });
});

const confirmDismiss = () => screen.getByRole('button', { name: onRow('Confirm dismiss') }) as HTMLButtonElement;

describe('the row controls', () => {
  it('names the write on the button, the same word as the card, and the target', () => {
    mount(row({ waitingActions: [escalate, ack, comment] }));
    const line = screen.getByTestId('waiting-action-INV-1-0');
    expect(line.textContent).toContain(`The alert of ${RULE}`);
    expect(line.textContent).toContain('The beacon matches a known C2 address.');
    // The button names the write, the word of the action card. "Execute"
    // named nothing.
    expect(ACTION_VERB).toEqual({ ack: 'Acknowledge', escalate: 'Escalate to case', comment: 'Add comment' });
    expect(
      screen.getByRole('button', { name: /^Escalate to case: /, description: `The alert of ${RULE}` }),
    ).toBeTruthy();
    expect(
      screen.getByRole('button', { name: /^Acknowledge this alert: /, description: `The alerts of ${RULE}` }),
    ).toBeTruthy();
    expect(
      screen.getByRole('button', { name: /^Add comment: Security Onion case case-7, /, description: 'Security Onion case case-7' }),
    ).toBeTruthy();
    expect(
      screen.getByRole('button', { name: /^Dismiss: /, description: `The alert of ${RULE}` }),
    ).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Execute/ })).toBeNull();
  });

  it('puts the write and Dismiss in the Tab order', async () => {
    const user = userEvent.setup();
    mount(row());
    await user.tab();
    expect(document.activeElement?.textContent).toBe('Escalate to case');
    await user.tab();
    expect(document.activeElement?.textContent).toBe('Dismiss');
  });

  it('turns the write off and states the reason when the server says so', () => {
    const reason =
      'ana set the verdict of this alert to false positive. This investigation reached true positive. Override the verdict of this investigation to act.';
    mount(row({ waitingActions: [{ ...escalate, executable: false, reason }] }));
    const write = screen.getByRole('button', { name: /^Escalate to case: / });
    expect(write).toBeDisabled();
    fireEvent.click(write);
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    expect(screen.getByTestId('waiting-action-reason').textContent).toBe(reason);
    // Dismiss writes nothing to Security Onion. The row keeps it.
    expect(screen.getByRole('button', { name: /^Dismiss: / })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a replay row offers no write, whatever the flag says', () => {
    mount(row({ ranBy: 'backtest', waitingActions: [{ ...escalate, executable: true }] }));
    expect(screen.queryByRole('button')).toBeNull();
    // With no button, the line names the type itself.
    expect(screen.getByTestId('waiting-action-INV-1-0').textContent).toContain('Escalate to case');
    expect(screen.getByTestId('waiting-action-reason').textContent).toBe(
      'Not executable. This investigation is a backtest replay.',
    );
    expect(executeAction).not.toHaveBeenCalled();
  });
});

// Review 2, finding 3: each row of Needs you stated the demo note, 5 times
// on one screen. The list states it once at its top, so the row leaves it
// out and the write keeps it in its hover.
describe('the demo note of a row', () => {
  it('leaves the demo note out of the row in the demo, and keeps it in the hover of the write', () => {
    // An Acknowledge: the demo Escalate is a press with a recorded result (G2),
    // so it carries no block in its hover.
    mount(row({ waitingActions: [{ ...ack, executable: false, reason: DEMO_ACTION_NOTE }] }), { demo: true });
    expect(screen.queryByTestId('waiting-action-reason')).toBeNull();
    const hovers = screen.getAllByRole('button').filter((b) => b.getAttribute('title') === DEMO_ACTION_NOTE);
    expect(hovers.length).toBeGreaterThan(0);
    expect(hovers.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
  });

  it('NEGATIVE CONTROL: another reason stays on the row in the demo', () => {
    mount(row({ waitingActions: [{ ...escalate, executable: false, reason: 'The alert is already on a case.' }] }), { demo: true });
    expect(screen.getByTestId('waiting-action-reason').textContent).toBe('The alert is already on a case.');
  });

  it('states the note of the list once, and only in the demo', () => {
    const { unmount } = render(
      <DemoProvider demo>
        <DemoListNote show />
      </DemoProvider>,
    );
    expect(screen.getByTestId('demo-list-note').textContent).toBe(DEMO_LIST_NOTE);
    unmount();
    // NEGATIVE CONTROL: no note outside the demo, and none with no blocked write.
    render(
      <DemoProvider demo={false}>
        <DemoListNote show />
      </DemoProvider>,
    );
    expect(screen.queryByTestId('demo-list-note')).toBeNull();
    render(
      <DemoProvider demo>
        <DemoListNote show={false} />
      </DemoProvider>,
    );
    expect(screen.queryByTestId('demo-list-note')).toBeNull();
  });
});

describe('the confirm', () => {
  // Review 2026-12-05, F9: with the confirm open, the opener and the confirm
  // were both primary. The line has one primary: the confirm.
  it('has one primary while the write confirm is open', () => {
    mount(row());
    const opener = screen.getByRole('button', { name: /^Escalate to case: / });
    // NEGATIVE CONTROL: before the confirm opens, the opener is the primary.
    expect(opener.getAttribute('data-variant')).toBe('primary');
    fireEvent.click(opener);
    const primaries = document.querySelectorAll('[data-variant="primary"]');
    expect(primaries).toHaveLength(1);
    expect(primaries[0].textContent).toBe('Open the case');
    expect(opener.getAttribute('data-variant')).toBe('secondary');
  });

  it('states the consequence of an escalate in one sentence and writes on confirm', async () => {
    executeAction.mockResolvedValue({
      status: 'executed',
      title: 'Escalate to case',
      detail: 'soc-ai created case 42. The alert is attached to it and marked escalated.',
      error: null,
      count: 1,
    });
    const { onDone } = mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    // The first click writes nothing.
    expect(executeAction).not.toHaveBeenCalled();
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(
      `Open a Security Onion case for the alert of ${RULE}.`,
    );
    fireEvent.click(screen.getByRole('button', { name: onRow('Open the case') }));
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('INV-1:0'));
    expect(executeAction).toHaveBeenCalledWith('INV-1', 0, undefined);
    expect(
      await screen.findByText('soc-ai created case 42. The alert is attached to it and marked escalated.'),
    ).toBeTruthy();
  });

  // The queue of the design refresh holds these rows. The row leaves the list
  // after the write, and the toast stated the case id as plain text with no
  // way to the case (range walk 2026-11-22, w5). The toast now opens the
  // investigation, whose card shows the case id as a link.
  it('opens the investigation from the result of an escalate, where the card links the case', async () => {
    executeAction.mockResolvedValue({
      status: 'executed',
      title: 'Escalate to case',
      detail: 'soc-ai created case 42. The alert is attached to it and marked escalated.',
      error: null,
      count: 1,
    });
    render(
      <MemoryRouter initialEntries={['/investigations']}>
        <DemoProvider demo={false}>
          <ToastProvider>
            <Routes>
              <Route
                path="/investigations"
                element={<WaitingActions row={row({ waitingActions: [escalate, comment] })} onDone={() => {}} onRestored={() => {}} />}
              />
              <Route path="/investigation/:id" element={<p>investigation page</p>} />
            </Routes>
          </ToastProvider>
        </DemoProvider>
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    fireEvent.click(screen.getByRole('button', { name: onRow('Open the case') }));
    await screen.findByText('soc-ai created case 42. The alert is attached to it and marked escalated.');
    fireEvent.click(screen.getByRole('button', { name: RESULT_OPEN_INVESTIGATION }));
    expect(await screen.findByText('investigation page')).toBeTruthy();
  });

  it('NEGATIVE CONTROL: the result of an acknowledge offers no way to a case', async () => {
    getActionScope.mockResolvedValue({ tool: 'ack_alert', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '' });
    executeAction.mockResolvedValue({
      status: 'executed',
      title: 'Acknowledge alert',
      detail: 'Alert acknowledged in Security Onion.',
      error: null,
      count: 1,
    });
    mount(row({ waitingActions: [ack] }));
    fireEvent.click(screen.getByRole('button', { name: /^Acknowledge this alert: / }));
    await screen.findByText('Alert acknowledged in Security Onion.');
    expect(screen.queryByRole('button', { name: RESULT_OPEN_INVESTIGATION })).toBeNull();
  });

  it('counts the alerts of an ack and offers the one-alert ack', async () => {
    getActionScope.mockResolvedValue({
      tool: 'ack_alert',
      scope: 'group',
      count: 9,
      hosts: 2,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: 'Acknowledge 9 alerts of this rule from the last 7 days on 2 machines.',
    });
    executeAction.mockResolvedValue({
      status: 'executed',
      title: 'Acknowledge alert',
      detail: 'Alert acknowledged in Security Onion.',
      error: null,
      count: 1,
    });
    mount(row({ waitingActions: [ack] }));
    // The count is on the rule button before any press.
    await screen.findByRole('button', { name: /^Acknowledge rule · 9 alerts: / });
    expect(getActionScope).toHaveBeenCalledWith('INV-1', 1);
    fireEvent.click(screen.getByRole('button', { name: /^Acknowledge this alert: / }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'alert'));
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
  });

  it('Cancel writes nothing', () => {
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    fireEvent.click(screen.getByRole('button', { name: onRow('Cancel') }));
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('closes on Escape and returns the focus to the write button', async () => {
    const user = userEvent.setup();
    mount(row());
    const write = screen.getByRole('button', { name: /^Escalate to case: / });
    await user.click(write);
    const confirm = screen.getByTestId('waiting-action-confirm');
    // The focus moves into the confirm, onto the button that writes nothing.
    expect(confirm.contains(document.activeElement)).toBe(true);
    expect(document.activeElement?.textContent).toBe('Cancel');
    await user.keyboard('{Escape}');
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    expect(document.activeElement).toBe(write);
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('keeps the row and states the error when the write fails', async () => {
    executeAction.mockResolvedValue({
      status: 'error',
      title: 'Escalate to case',
      detail: '',
      error: 'Security Onion refused the case.',
      count: null,
    });
    const { onDone } = mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    fireEvent.click(screen.getByRole('button', { name: onRow('Open the case') }));
    expect((await screen.findByRole('alert')).textContent).toBe('Security Onion refused the case.');
    expect(onDone).not.toHaveBeenCalled();
  });

  // Walk 2026-12-12, state C: the group ack of a row answered "Acknowledged 0
  // of 5 alerts ... 5 failed." with no reason.
  it('gives the reason of the failed writes of a group ack', async () => {
    getActionScope.mockResolvedValue({
      tool: 'ack_alert',
      scope: 'group',
      count: 5,
      hosts: 1,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: 'Acknowledge 5 alerts of this rule from the last 7 days on 1 machine.',
    });
    executeAction.mockResolvedValue({
      status: 'error',
      title: 'Acknowledge alert',
      detail: '',
      error: 'soc-ai acknowledged no alert of this rule from the last 7 days. The acknowledge of 5 alerts failed.',
      count: 0,
      failed_cause: 'audit',
    });
    const { onDone } = mount(row({ waitingActions: [ack] }));
    fireEvent.click(await screen.findByRole('button', { name: /^Acknowledge rule · 5 alerts: / }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('The acknowledge of 5 alerts failed.');
    expect(alert.textContent).toContain('soc-ai cannot write the audit trail.');
    expect(alert.textContent).toContain('Check the Audit trail row on the Status page.');
    expect(onDone).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: the demo blocks the write before the request', () => {
    mount(row(), { demo: true });
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    fireEvent.click(screen.getByRole('button', { name: onRow('Open the case') }));
    expect(executeAction).not.toHaveBeenCalled();
    expect(screen.getByTestId('demo-refusal').textContent).toBe(
      'The read-only demo blocks this action. A live deployment runs it.',
    );
  });
});

// Outside review 2, G2: the demo never showed the main action working. The
// server marks the Escalate of the demo not executable with the demo note, so
// the button was off. The demo now offers the press, and the press shows a
// recorded result that says that the demo changes no record. The demo server
// still refuses each write, and the row sends none.
describe('the Escalate of the demo', () => {
  const demoEscalate: WaitingAction = { ...escalate, executable: false, reason: DEMO_ACTION_NOTE };

  it('offers the press and shows a recorded result with no write', () => {
    mount(row({ waitingActions: [demoEscalate] }), { demo: true });
    const button = screen.getByRole('button', { name: /^Escalate to case: / }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    expect(screen.queryByTestId('waiting-action-reason')).toBeNull();
    fireEvent.click(button);
    fireEvent.click(screen.getByRole('button', { name: onRow('Open the case') }));
    expect(executeAction).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByTestId('waiting-action-demo-result').textContent).toBe(DEMO_ESCALATE_RESULT);
  });

  it('keeps the button off outside the demo and for another block', () => {
    mount(row({ waitingActions: [demoEscalate] }));
    expect((screen.getByRole('button', { name: /^Escalate to case: / }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('keeps the button off in the demo when another rule blocks the write', () => {
    const verdict: WaitingAction = { ...escalate, executable: false, reason: 'An analyst set the verdict.' };
    mount(row({ waitingActions: [verdict] }), { demo: true });
    expect((screen.getByRole('button', { name: /^Escalate to case: / }) as HTMLButtonElement).disabled).toBe(true);
  });
});

// Review 2026-11-23, R22: the confirm of an ack on a queue row read
// "Acknowledge this alert" while the count read was on its way and after it
// failed. The press sent the group scope, and Security Onion acknowledged
// every open alert of the rule. The label states what the press writes.
//
// Bulk-chat round 2, owner decision B: the row asks no question first. Two
// buttons each write at once, and each label states what one press writes.
describe('the two Acknowledge buttons', () => {
  const groupScope = {
    tool: 'ack_alert',
    scope: 'group',
    count: 34,
    hosts: 3,
    held: 0,
    rangeLabel: 'the last 7 days',
    sentence: 'Acknowledge 34 alerts of this rule from the last 7 days on 3 machines.',
  };
  const alertButton = () => screen.getByTestId('waiting-action-ack-alert') as HTMLButtonElement;
  const ruleButton = () => screen.getByTestId('waiting-action-ack-rule') as HTMLButtonElement;

  it('writes the alerts of the rule at once, and the label states the count', async () => {
    getActionScope.mockResolvedValue(groupScope);
    executeAction.mockResolvedValue({ status: 'executed', title: 'Acknowledge alert', detail: 'Acknowledged 34 alerts.', error: null, count: 34 });
    const { onDone } = mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 34 alerts'));
    expect(alertButton().textContent).toBe('Acknowledge this alert');
    // NEGATIVE CONTROL: no write and no confirm before the press.
    expect(executeAction).not.toHaveBeenCalled();
    fireEvent.click(ruleButton());
    // The press carries the count of the label. The server writes nothing
    // when its plan holds another count (review of the bar 2026-12-19, 3).
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'group', false, null, 34));
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('INV-1:1'));
  });

  // Dogfood round 2, R2-RANGE-4: the row of the Investigations list stated
  // the window of the count in the hover only. The analyst read the press as
  // each open alert of the rule.
  it('states the window of the count on a row of the Investigations list', async () => {
    getActionScope.mockResolvedValue(groupScope);
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 34 alerts'));
    expect(screen.getByTestId('waiting-action-window').textContent).toBe(ACK_RULE_WINDOW);
  });

  it('control: a row of Needs you states the window in its write sentence, and no second line', async () => {
    getActionScope.mockResolvedValue(groupScope);
    render(
      <MemoryRouter>
        <ToastProvider>
          <WaitingActionLine
            row={{ id: 'INV-1', name: RULE }}
            action={{ ...ack, rationale: 'Acknowledges the alerts of this rule from the last 7 days in Security Onion.' }}
            onDone={vi.fn()}
            onRestored={vi.fn()}
            buttonsFirst
          />
        </ToastProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 34 alerts'));
    expect(screen.queryByTestId('waiting-action-window')).toBeNull();
  });

  // Review of the bar 2026-12-19, finding 3: the label read the count once,
  // when the row came into view. On a page that stayed open it stated 12
  // while one press acknowledged 57, with no undo.
  it('reads the count again after the server refuses a changed count, and writes nothing', async () => {
    getActionScope.mockResolvedValueOnce({ ...groupScope, count: 12 });
    getActionScope.mockResolvedValue({ ...groupScope, count: 57 });
    const changed = 'The alerts of this rule changed after soc-ai counted them. soc-ai acknowledged no alert. The button now states the new count.';
    executeAction.mockRejectedValue(new ApiError(changed, 409, 'ack_count_changed'));
    const { onDone } = mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 12 alerts'));
    fireEvent.click(ruleButton());
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'group', false, null, 12));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 57 alerts'));
    expect(screen.getByRole('alert').textContent).toBe(changed);
    expect(getActionScope).toHaveBeenCalledTimes(2);
    // NEGATIVE CONTROL: the row stays, and the next press sends the new count.
    expect(onDone).not.toHaveBeenCalled();
    executeAction.mockResolvedValue({ status: 'executed', title: 'Acknowledge alert', detail: 'Acknowledged 57 alerts.', error: null, count: 57 });
    fireEvent.click(ruleButton());
    await waitFor(() => expect(executeAction).toHaveBeenLastCalledWith('INV-1', 1, 'group', false, null, 57));
  });

  it('reads the count again when the pointer or the focus comes to the rule button after a while', async () => {
    let now = 1_000_000;
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now);
    try {
      getActionScope.mockResolvedValueOnce({ ...groupScope, count: 12 });
      getActionScope.mockResolvedValue({ ...groupScope, count: 57 });
      mount(row({ waitingActions: [ack] }));
      await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 12 alerts'));
      // NEGATIVE CONTROL: a fresh count is not read again.
      fireEvent.pointerEnter(ruleButton());
      fireEvent.focus(ruleButton());
      expect(getActionScope).toHaveBeenCalledTimes(1);
      now += 16_000;
      fireEvent.pointerEnter(ruleButton());
      // The old label stays while the read is on its way: the button does
      // not turn off under the pointer.
      expect(ruleButton().textContent).toBe('Acknowledge rule · 12 alerts');
      expect(ruleButton()).toBeEnabled();
      await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 57 alerts'));
      expect(getActionScope).toHaveBeenCalledTimes(2);
      now += 16_000;
      fireEvent.focus(ruleButton());
      await waitFor(() => expect(getActionScope).toHaveBeenCalledTimes(3));
    } finally {
      clock.mockRestore();
    }
  });

  // Review of the bar 2026-12-19, finding 6: a row that cannot execute read
  // no scope, and its rule button stated "counting alerts" with no end.
  it('shows the plain rule button, off, with the reason, on a row that cannot execute', async () => {
    getActionScope.mockResolvedValue(groupScope);
    mount(row({ waitingActions: [{ ...ack, executable: false, reason: 'The demo changes no record.' }] }));
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(ruleButton().textContent).toBe(ACK_RULE_PLAIN);
    expect(ruleButton()).toBeDisabled();
    expect(ruleButton().title).toBe('The demo changes no record.');
    expect(alertButton()).toBeDisabled();
    expect(screen.queryByText(/counting alerts/)).toBeNull();
    expect(getActionScope).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a rule press with no known count and the alert press send no count', async () => {
    getActionScope.mockRejectedValue(new Error('grid down'));
    executeAction.mockResolvedValue({ status: 'executed', title: 'Acknowledge alert', detail: 'Done.', error: null, count: 1 });
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe(ACK_RULE_NOT_KNOWN));
    fireEvent.click(alertButton());
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'alert'));
  });

  it('writes the one alert at once, also while soc-ai counts the alerts', async () => {
    let answer: (s: unknown) => void = () => {};
    getActionScope.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    executeAction.mockResolvedValue({ status: 'executed', title: 'Acknowledge alert', detail: 'Alert acknowledged in Security Onion.', error: null, count: 1 });
    mount(row({ waitingActions: [ack] }));
    // The rule button holds its press until the count arrives.
    await waitFor(() => expect(ruleButton().textContent).toBe(ACK_RULE_COUNTING));
    expect(ruleButton()).toBeDisabled();
    expect(ruleButton().title).toContain(ACK_COUNTING);
    fireEvent.click(ruleButton());
    expect(executeAction).not.toHaveBeenCalled();
    await act(async () => answer(groupScope));
    expect(ruleButton()).toBeEnabled();
    fireEvent.click(alertButton());
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'alert'));
  });

  it('states that the count is not known when the read fails, and the rule press writes the group', async () => {
    getActionScope.mockRejectedValue(new Error('grid down'));
    executeAction.mockResolvedValue({ status: 'executed', title: 'Acknowledge alert', detail: 'Done.', error: null, count: 34 });
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe(ACK_RULE_NOT_KNOWN));
    expect(ruleButton()).toBeEnabled();
    expect(ruleButton().title).toContain(ACK_COUNT_FAILED);
    fireEvent.click(ruleButton());
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 1, 'group'));
  });

  it('states that the count is not known when the grid did not answer the group read', async () => {
    getActionScope.mockResolvedValue({ ...groupScope, count: null, hosts: null, sentence: ACK_COUNT_FAILED });
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe(ACK_RULE_NOT_KNOWN));
    expect(ruleButton()).toBeEnabled();
  });

  it('states that soc-ai has no undo for the write in the hover of each button', async () => {
    getActionScope.mockResolvedValue(groupScope);
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().title).toBe(`${groupScope.sentence} ${NO_UNDO}`));
    expect(alertButton().title).toBe(NO_UNDO);
  });

  it('turns the rule button off for a count of 0, and the alert button stays', async () => {
    getActionScope.mockResolvedValue({ ...groupScope, count: 0, sentence: 'soc-ai has no alert of this rule to acknowledge from the last 7 days.' });
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 0 alerts'));
    expect(ruleButton()).toBeDisabled();
    expect(alertButton()).toBeEnabled();
  });

  // At 390 px the rule button ran past the edge of the Needs you row: the
  // group of the buttons did not wrap.
  it('lets the buttons of the line wrap on a narrow row', async () => {
    getActionScope.mockResolvedValue(groupScope);
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(ruleButton().textContent).toBe('Acknowledge rule · 34 alerts'));
    const group = ruleButton().parentElement!;
    expect(group).toContainElement(alertButton());
    expect(group.className.split(/\s+/)).toContain('flex-wrap');
    expect(group.className.split(/\s+/)).not.toContain('flex-none');
  });

  it('NEGATIVE CONTROL: an ack of one alert shows the alert button only, as the primary', async () => {
    getActionScope.mockResolvedValue({ tool: 'ack_alert', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '' });
    mount(row({ waitingActions: [ack] }));
    await waitFor(() => expect(screen.queryByTestId('waiting-action-ack-rule')).toBeNull());
    expect(alertButton().getAttribute('data-variant')).toBe('primary');
  });

  it('NEGATIVE CONTROL: the demo blocks the write before the request', async () => {
    getActionScope.mockResolvedValue(groupScope);
    mount(row({ waitingActions: [ack] }), { demo: true });
    fireEvent.click(alertButton());
    expect(executeAction).not.toHaveBeenCalled();
    expect(screen.getByTestId('demo-refusal').textContent).toBe(
      'The read-only demo blocks this action. A live deployment runs it.',
    );
  });

  it('names the case of another alert of the pair in the confirm of an escalate', async () => {
    // Panel 1.6.2, M8: a second case for one activity was easy to open.
    getActionScope.mockResolvedValue({
      tool: 'escalate_to_case',
      scope: 'alert',
      count: 1,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'Open one Security Onion case for this alert.',
      cases: [],
      casesComplete: true,
      pairCases: [
        { id: 'case-a', url: null },
        { id: 'case-b', url: null },
      ],
    });
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const confirm = screen.getByTestId('waiting-action-confirm');
    expect(await within(confirm).findByTestId('pair-cases')).toHaveTextContent(
      'Other alerts of this rule on the same machines are on cases case-a, case-b.',
    );
    expect(within(confirm).getAllByRole('button')[0]).toBeEnabled();
  });

  it('states the other alerts of the pair, and the press attaches them', async () => {
    const sentence =
      'Open one Security Onion case and attach 4 alerts of this rule on the same machines from the last 7 days.';
    getActionScope.mockResolvedValue({
      tool: 'escalate_to_case',
      scope: 'alert',
      count: 1,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence,
      pairAlerts: 3,
      pairNote: 'An earlier escalate on the same machines has no result yet.',
    });
    executeAction.mockResolvedValue({ status: 'executed', title: 'Escalate to case', detail: 'd', count: 1 });
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const press = await screen.findByRole('button', { name: onRow('Open the case and attach 4 alerts') });
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(sentence);
    expect(screen.getByTestId('pair-note').textContent).toContain('no result yet');
    fireEvent.click(press);
    await waitFor(() => expect(executeAction).toHaveBeenCalledTimes(1));
    expect(executeAction.mock.calls[0]?.slice(2)).toEqual([undefined, false, null, null, 3]);
  });

  it('NEGATIVE CONTROL: an escalate holds no press, and the confirm of an alert on a case states no undo', async () => {
    getActionScope.mockResolvedValue({
      tool: 'escalate_to_case',
      scope: 'alert',
      count: 0,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'The alert is already on case case-a. soc-ai opens no second case.',
      cases: [{ id: 'case-a', url: null }],
      casesComplete: true,
    });
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const press = within(screen.getByTestId('waiting-action-confirm')).getAllByRole('button')[0];
    expect(press).toBeEnabled();
    await screen.findByTestId('action-cases');
    expect(screen.getByTestId('waiting-action-confirm').textContent).not.toContain(NO_UNDO);
  });
});

// Review 2026-11-23, M4: the case of a finding also attaches the alerts
// that the finding cites. While the count read was on its way, the confirm
// stated "Open a Security Onion case for the finding X." and the press
// "Open the case" wrote the case and attached the alerts. The confirm now
// states the words of the action card, and the press waits for the count.
describe('the count of a finding case', () => {
  const confirmPress = () => within(screen.getByTestId('waiting-action-confirm')).getAllByRole('button')[0];
  const finding = { ...escalate, target: 'LFI on 10.20.30.164', targetType: 'finding' as const };

  it('holds the press of a finding escalate while soc-ai counts the alerts that the case attaches', async () => {
    let answer: (s: unknown) => void = () => {};
    getActionScope.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    executeAction.mockResolvedValue({ status: 'executed', title: 'Escalate to case', detail: 'Case 42.', error: null, count: 3 });
    mount(row({ waitingActions: [finding] }));
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const confirm = await screen.findByTestId('waiting-action-confirm');
    await waitFor(() => expect(confirm.textContent).toContain(FINDING_CASE_COUNTING));
    expect(confirmPress()).toBeDisabled();
    fireEvent.click(confirmPress());
    expect(executeAction).not.toHaveBeenCalled();
    // The count arrives: the confirm and the label state the alerts.
    await act(async () =>
      answer({
        tool: 'escalate_to_case',
        scope: 'finding',
        count: 3,
        hosts: null,
        held: 0,
        rangeLabel: '',
        sentence: 'Open one Security Onion case for this finding. soc-ai attaches 3 alerts that the finding cites.',
      }),
    );
    expect(confirm.textContent).toContain('soc-ai attaches 3 alerts that the finding cites.');
    expect(confirmPress()).toBeEnabled();
    expect(confirmPress().textContent).toContain('Open the case and attach 3 alerts');
    fireEvent.click(confirmPress());
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('INV-1', 0, undefined));
  });

  it('states that soc-ai could not count the alerts of a finding case when the read fails', async () => {
    getActionScope.mockRejectedValue(new Error('grid down'));
    mount(row({ waitingActions: [finding] }));
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const confirm = await screen.findByTestId('waiting-action-confirm');
    await waitFor(() => expect(confirm.textContent).toContain(FINDING_CASE_COUNT_FAILED));
    expect(confirmPress()).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the escalate of an alert keeps its press while the case read is on its way', async () => {
    getActionScope.mockReturnValue(new Promise(() => {}));
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    await waitFor(() => expect(getActionScope).toHaveBeenCalled());
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(
      `Open a Security Onion case for the alert of ${RULE}.`,
    );
    expect(screen.getByTestId('waiting-action-confirm').textContent).not.toContain(FINDING_CASE_COUNTING);
    expect(confirmPress()).toBeEnabled();
  });
});

// The line in a row of Needs you: the row keeps a receipt with the undo, so
// the line asks no confirm before a Dismiss and pushes no toast after a write
// (findings queue-3 and queue-13). The Investigations list keeps the default.
describe('the line of a row that keeps a receipt', () => {
  function mountLine(over: Partial<Parameters<typeof WaitingActionLine>[0]> = {}) {
    const onDone = vi.fn();
    const onDismissed = vi.fn();
    const onExecuted = vi.fn();
    render(
      <MemoryRouter>
        <ToastProvider>
          <WaitingActionLine
            row={{ id: 'INV-1', name: RULE }}
            action={escalate}
            onDone={onDone}
            onRestored={vi.fn()}
            onDismissed={onDismissed}
            onExecuted={onExecuted}
            toastOnDismiss={false}
            toastOnExecute={false}
            confirmDismiss={false}
            buttonsFirst
            {...over}
          />
        </ToastProvider>
      </MemoryRouter>,
    );
    return { onDone, onDismissed, onExecuted };
  }

  it('writes a Dismiss on one press, with no confirm and no scope read', async () => {
    dismissAction.mockResolvedValue({ dismissed: true, by: 'ana', at: '2026-10-20T10:00:00Z' });
    const { onDone, onDismissed } = mountLine();
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss: / }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('INV-1', 0));
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    expect(getDismissScope).not.toHaveBeenCalled();
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('INV-1:0'));
    expect(onDismissed).toHaveBeenCalledWith('INV-1:0');
    expect(screen.queryByRole('region', { name: 'Notifications' })).toBeNull();
  });

  it('keeps the confirm of a write, and gives the answer to the row with no toast', async () => {
    getActionScope.mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] });
    executeAction.mockResolvedValue({ status: 'executed', title: '', detail: 'Opened Security Onion case 42.', error: null, count: 1 });
    const { onExecuted, onDone } = mountLine();
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    expect(executeAction).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole('button', { name: onRow('Open the case') }));
    await waitFor(() => expect(onExecuted).toHaveBeenCalledWith(expect.objectContaining({ detail: 'Opened Security Onion case 42.' })));
    expect(onDone).toHaveBeenCalledWith('INV-1:0');
    expect(screen.queryByRole('region', { name: 'Notifications' })).toBeNull();
  });

  // Review 2026-12-06, decide-f13: the line opened with a noun phrase, "The
  // finding X.", and an escalate wore a check mark, which reads as done.
  it('leads with the buttons, then states the write with its target in one sentence', () => {
    mountLine();
    const line = screen.getByTestId('waiting-action-INV-1-0');
    const button = within(line).getByRole('button', { name: /Escalate to case/ });
    // The row names the rule on line 2: the line reads "of this rule", and
    // the rule name stays for a screen reader (walk 3 2026-12-06, decide-x6).
    const text = within(line).getByTestId('waiting-action-consequence');
    expect(text.querySelector('[aria-hidden]')).toHaveTextContent(
      /^Opens one Security Onion case for the alerts of this rule on these machines\.$/,
    );
    const full = `Opens one Security Onion case for the alerts of ${RULE} on these machines.`;
    expect(text.querySelector('.sr-only')).toHaveTextContent(full);
    expect(button.compareDocumentPosition(text) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(button).toHaveAttribute('data-variant', 'primary');
    // The sentence is the description of the button.
    expect(within(line).getByRole('button', { name: /Escalate to case/, description: full })).toBe(button);
    // An escalate wears a case icon, never the check of a done write.
    expect(button.querySelector('.lucide-briefcase')).not.toBeNull();
    expect(button.querySelector('.lucide-check')).toBeNull();
  });

  it('reads "for the finding" when line 2 names the finding, and keeps the name for a screen reader (decide-y11)', () => {
    mountLine({ action: { ...escalate, target: RULE, targetType: 'finding' as const } });
    const text = screen.getByTestId('waiting-action-consequence');
    expect(text.querySelector('[aria-hidden]')).toHaveTextContent(/^Opens a Security Onion case for the finding\.$/);
    expect(text.querySelector('.sr-only')).toHaveTextContent(`Opens a Security Onion case for the finding ${RULE}.`);
  });

  it('NEGATIVE CONTROL: a finding with another name keeps the name on screen', () => {
    mountLine({ action: { ...escalate, target: 'Other finding', targetType: 'finding' as const } });
    const text = screen.getByTestId('waiting-action-consequence');
    expect(text.querySelector('[aria-hidden]')).toBeNull();
    expect(text).toHaveTextContent(/^Opens a Security Onion case for the finding Other finding\.$/);
  });

  it('hides the consequence while the confirm of the write states it', async () => {
    getActionScope.mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] });
    mountLine();
    const text = screen.getByTestId('waiting-action-consequence');
    expect(text).not.toHaveClass('sr-only');
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    await screen.findByTestId('waiting-action-confirm');
    expect(text).toHaveClass('sr-only');
  });

  it('sets the caution of the confirm in neutral text, with an amber icon only', async () => {
    getActionScope.mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] });
    mountLine();
    fireEvent.click(screen.getByRole('button', { name: /Escalate to case/ }));
    const confirm = await screen.findByTestId('waiting-action-confirm');
    const caution = confirm.firstElementChild as HTMLElement;
    expect(caution).toHaveClass('text-text-2');
    expect(caution).not.toHaveClass('text-warn');
    expect(caution.querySelector('svg')).toHaveClass('text-warn');
  });

  it('gives the Dismiss of a row the quiet form with no icon', () => {
    mountLine();
    const dismiss = screen.getByRole('button', { name: /^Dismiss/ });
    expect(dismiss).toHaveAttribute('data-variant', 'quiet');
    expect(dismiss.querySelector('.lucide-x')).toBeNull();
  });

  it('NEGATIVE CONTROL: the line of the Investigations list keeps the bordered Dismiss with its icon', () => {
    mountLine({ buttonsFirst: false });
    const dismiss = screen.getByRole('button', { name: /^Dismiss/ });
    expect(dismiss).toHaveAttribute('data-variant', 'secondary');
    expect(dismiss.querySelector('.lucide-x')).not.toBeNull();
  });

  it('states one sentence for each type, and an ack keeps the window of the server', () => {
    const finding = { ...escalate, target: 'Legacy NTLMv1 protocol observed once', targetType: 'finding' as const };
    expect(consequenceText(finding, RULE)).toBe(
      'Opens a Security Onion case for the finding Legacy NTLMv1 protocol observed once.',
    );
    expect(consequenceText(comment, RULE)).toBe('Adds a comment to Security Onion case case-7.');
    // NEGATIVE CONTROL: the write of an ack names its window, so it stays.
    expect(consequenceText(ack, RULE)).toBe(`The alerts of ${RULE}. ${ack.rationale}`);
  });

  // triage-y5 (review 2026-12-06): the decision line printed a raw document
  // id in a parenthesis.
  it('drops a cited document id from the reason of the line', () => {
    const cited = { ...ack, rationale: 'RC4 TGS for a service SPN is a confirmed Kerberoasting signature (yQRpbKABrLbNECWivgi1).' };
    expect(consequenceText(cited, RULE)).toBe(
      `The alerts of ${RULE}. RC4 TGS for a service SPN is a confirmed Kerberoasting signature.`,
    );
    // NEGATIVE CONTROL: a parenthesis of words, and a lower-case token of
    // 20 characters, stay.
    expect(withoutDocIds('The host is a scanner (the vulnerability scanner).')).toBe(
      'The host is a scanner (the vulnerability scanner).',
    );
    expect(withoutDocIds('The name is long (abcdefghijklmnopqrst).')).toBe('The name is long (abcdefghijklmnopqrst).');
  });

  it('drops a cited document id from the reason line of the list row', () => {
    mountLine({
      buttonsFirst: false,
      action: { ...escalate, rationale: 'RC4 TGS is a confirmed Kerberoasting signature (yQRpbKABrLbNECWivgi1).' },
    });
    expect(screen.getByTestId('waiting-action-why').textContent).toBe(
      'RC4 TGS is a confirmed Kerberoasting signature.',
    );
  });

  // triage-w7 (review 2026-12-06): the Needs you view printed "anonymous set
  // the verdict to true positive. Open a Security Onion case for this
  // alert." under a row whose headline and chip state that verdict.
  it('drops the sentence of an override and its fixed step from the line', () => {
    const overridden = { ...ack, rationale: 'anonymous set the verdict to false positive. Acknowledge the alert.' };
    expect(consequenceText(overridden, RULE)).toBe(`The alerts of ${RULE}.`);
    expect(rationaleWithoutAnyOverride('anonymous set the verdict to true positive. Open a Security Onion case for this alert.')).toBe('');
    // NEGATIVE CONTROL: a rationale with no override stays whole, and so
    // does a step with no override before it.
    expect(rationaleWithoutAnyOverride('The scanner is known. Acknowledge the alert.')).toBe(
      'The scanner is known. Acknowledge the alert.',
    );
  });

  // Pre-deploy review 2: a login with a dot, such as "first.last" or an
  // email, did not match, so the row printed the override sentence again.
  it('drops the override sentence of a user name with a dot or an at sign', () => {
    expect(rationaleWithoutAnyOverride('first.last set the verdict to true positive. Open a Security Onion case for this alert.')).toBe('');
    expect(rationaleWithoutAnyOverride('jane.doe@corp.example set the verdict to false positive. Acknowledge the alert.')).toBe('');
    // NEGATIVE CONTROL: a longer sentence that only holds the words stays whole.
    const mention = 'The rule set the verdict to true positive before the update of the sensor.';
    expect(rationaleWithoutAnyOverride(mention)).toBe(mention);
  });

  it('NEGATIVE CONTROL: an ack keeps the check icon on both buttons', () => {
    mountLine({ action: ack });
    const line = screen.getByTestId('waiting-action-INV-1-1');
    const buttons = within(line).getAllByRole('button', { name: /^Acknowledge/ });
    expect(buttons).toHaveLength(2);
    for (const button of buttons) expect(button.querySelector('.lucide-check')).not.toBeNull();
  });

  it('NEGATIVE CONTROL: a second line of the row has no primary', () => {
    mountLine({ primary: false });
    expect(screen.getByRole('button', { name: /Escalate to case/ })).toHaveAttribute('data-variant', 'secondary');
  });

  it('names the person in the receipt words when the session knows one', () => {
    expect(dismissedByWords(escalate, RULE, 'j.chen')).toBe(`j.chen dismissed the escalation of ${RULE}.`);
    expect(dismissedByWords(escalate, RULE, null)).toBe(`You dismissed the escalation of ${RULE}.`);
  });
});

describe('Dismiss', () => {
  it('asks what the card asks, then offers an undo', async () => {
    dismissAction.mockResolvedValue({ dismissed: true, by: 'ana', at: '2026-10-20T10:00:00Z' });
    restoreAction.mockResolvedValue({ dismissed: false, by: 'ana', at: '2026-10-20T10:01:00Z' });
    const { onDone, onRestored } = mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss: / }));
    expect(dismissAction).not.toHaveBeenCalled();
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(
      'The press dismisses this recommended action. soc-ai records your name and the time. You can undo it.',
    );
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    // NEGATIVE CONTROL: the server states no queue effect, and the confirm adds none.
    expect(screen.getByTestId('waiting-action-confirm').textContent).not.toContain('Needs you');
    fireEvent.click(confirmDismiss());
    await waitFor(() => expect(onDone).toHaveBeenCalledWith('INV-1:0'));
    expect(dismissAction).toHaveBeenCalledWith('INV-1', 0);
    expect(await screen.findByText(`You dismissed the escalation of ${RULE}.`)).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
    });
    expect(restoreAction).toHaveBeenCalledWith('INV-1', 0);
    await waitFor(() => expect(onRestored).toHaveBeenCalledWith('INV-1:0'));
  });

  // Lab round 2026-11-22, X13: the row confirm asked the text of the card
  // and never stated that the investigation leaves Needs you.
  it('reads the scope when the confirm opens, holds the press, then states the leave', async () => {
    let answer: (scope: { leaves: string[] }) => void = () => {};
    getDismissScope.mockReturnValueOnce(new Promise((resolve) => (answer = resolve)));
    dismissAction.mockResolvedValue({ dismissed: true, by: 'ana', at: '2026-10-20T10:00:00Z' });
    mount(row({ waitingActions: [ack] }));
    // The list asks nothing for a row before the press on Dismiss.
    expect(getDismissScope).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss: / }));
    expect(getDismissScope).toHaveBeenCalledWith([{ id: 'INV-1', index: 1 }]);
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(DISMISS_SCOPE_READING);
    expect(confirmDismiss().disabled).toBe(true);
    fireEvent.click(confirmDismiss());
    expect(dismissAction).not.toHaveBeenCalled();
    await act(async () => answer({ leaves: ['INV-1'] }));
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(
      `You can undo it. ${DISMISS_LEAVES_TEXT}`,
    );
    fireEvent.click(confirmDismiss());
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('INV-1', 1));
  });

  it('states a failed read of the scope and holds the press no longer', async () => {
    getDismissScope.mockRejectedValueOnce(new Error('The request did not return in 20 s.'));
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss: / }));
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    const text = screen.getByTestId('waiting-action-confirm').textContent;
    expect(text).toContain(DISMISS_SCOPE_FAILED);
    expect(text).not.toContain(DISMISS_LEAVES_TEXT);
  });

  it('reads the scope again when Needs you changes while the confirm is open', async () => {
    mount(row({ waitingActions: [escalate, ack] }));
    const line = screen.getByTestId('waiting-action-INV-1-0');
    fireEvent.click(within(line).getByRole('button', { name: /^Dismiss: / }));
    await waitFor(() => expect(confirmDismiss().disabled).toBe(false));
    expect(screen.getByTestId('waiting-action-confirm').textContent).not.toContain(DISMISS_LEAVES_TEXT);
    // The other action of the row leaves: this Dismiss is now the last one.
    getDismissScope.mockResolvedValueOnce({ leaves: ['INV-1'] });
    act(() => emitNeedsYouChanged());
    await waitFor(() =>
      expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(DISMISS_LEAVES_TEXT),
    );
    expect(getDismissScope).toHaveBeenCalledTimes(2);
  });

  it('NEGATIVE CONTROL: the write confirm reads no Dismiss scope', async () => {
    getActionScope.mockResolvedValue(null);
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    await waitFor(() => expect(getActionScope).toHaveBeenCalled());
    expect(getDismissScope).not.toHaveBeenCalled();
    expect(screen.getByTestId('waiting-action-confirm').textContent).not.toContain('Needs you');
  });
});

// Verify 2026-10-20, V3-N4. The row called a finding or a lead "The alert
// of ...". The server names the type of the target, and the row says it.
describe('the target', () => {
  it('names a finding, a lead, an alert and a case', () => {
    const finding = { ...escalate, target: 'RC4 ticket for svc_sql', targetType: 'finding' as const };
    expect(actionTargetText(finding, RULE)).toBe('The finding RC4 ticket for svc_sql');
    const lead = { ...escalate, target: 'beacon pair', targetType: 'lead' as const };
    expect(actionTargetText(lead, RULE)).toBe('The lead beacon pair');
    // A lead title that names the lead already reads as it is.
    const named = { ...lead, target: 'Lead 17 on 192.0.2.50' };
    expect(actionTargetText(named, RULE)).toBe('Lead 17 on 192.0.2.50');
    expect(actionTargetText(escalate, RULE)).toBe(`The alert of ${RULE}`);
    expect(actionTargetText(comment, RULE)).toBe('Security Onion case case-7');
  });

  it('NEGATIVE CONTROL: a row of a finding never says "The alert of"', () => {
    mount(
      row({ waitingActions: [{ ...escalate, target: 'RC4 ticket for svc_sql', targetType: 'finding' }] }),
    );
    const line = screen.getByTestId('waiting-action-INV-1-0');
    expect(line.textContent).toContain('The finding RC4 ticket for svc_sql');
    expect(line.textContent).not.toContain('The alert of');
  });
});

// Verify 2026-10-20, V3-N9. Escape closed the confirm only while the focus
// was inside it. The analyst clicked the row, and Escape then did nothing.
describe('Escape on the row', () => {
  it('closes the confirm when the focus left it for the page', async () => {
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    expect(screen.getByTestId('waiting-action-confirm')).toBeTruthy();
    (document.activeElement as HTMLElement | null)?.blur();
    expect(document.activeElement).toBe(document.body);
    fireEvent.keyDown(document.body, { key: 'Escape' });
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('closes the confirm when the focus is on another control of the row', () => {
    mount(row({ waitingActions: [escalate, ack] }));
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const other = screen.getByRole('button', { name: /^Acknowledge this alert: / });
    other.focus();
    fireEvent.keyDown(other, { key: 'Escape' });
    expect(screen.queryByTestId('waiting-action-confirm')).toBeNull();
  });

  it('NEGATIVE CONTROL: Escape on a control outside the row keeps the confirm', () => {
    render(
      <div>
        <button type="button">Outside</button>
      </div>,
    );
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const outside = screen.getByRole('button', { name: 'Outside' });
    outside.focus();
    fireEvent.keyDown(outside, { key: 'Escape' });
    expect(screen.getByTestId('waiting-action-confirm')).toBeTruthy();
  });
});

// Verify 2026-10-20, V3-N2. The alert was on two cases, and the confirm said
// it opens a case. The execute route opens no second case. The confirm reads
// the cases from the scope route and names each one.
describe('the escalate confirm on an alert already on a case', () => {
  it('names and links the cases, and says no second case opens', async () => {
    getActionScope.mockResolvedValue({
      tool: 'escalate_to_case',
      scope: 'alert',
      count: 0,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'The alert is already on cases case-a, case-b. soc-ai opens no second case.',
      cases: [
        { id: 'case-a', url: 'https://so.example/#/case/case-a' },
        { id: 'case-b', url: null },
      ],
      casesComplete: true,
    });
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    const confirm = await screen.findByTestId('action-cases');
    expect(getActionScope).toHaveBeenCalledWith('INV-1', 0);
    expect(confirm.textContent).toBe('The alert is already on cases case-a, case-b.');
    expect(screen.getByRole('link', { name: 'case-a' })).toHaveAttribute(
      'href',
      'https://so.example/#/case/case-a',
    );
    expect(screen.getByTestId('waiting-action-confirm').textContent).toContain(
      'soc-ai opens no second case. The press records this action as done.',
    );
    expect(screen.getByRole('button', { name: onRow('Record as done') })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: no case keeps the sentence that opens one', async () => {
    getActionScope.mockResolvedValue({
      tool: 'escalate_to_case',
      scope: 'alert',
      count: 1,
      hosts: null,
      held: 0,
      rangeLabel: '',
      sentence: 'Open one Security Onion case for this alert.',
      cases: [],
      casesComplete: true,
    });
    mount(row());
    fireEvent.click(screen.getByRole('button', { name: /^Escalate to case: / }));
    await waitFor(() => expect(getActionScope).toHaveBeenCalled());
    expect(screen.queryByTestId('action-cases')).toBeNull();
    expect(screen.getByRole('button', { name: onRow('Open the case') })).toBeTruthy();
  });
});

describe('actionConfirmText', () => {
  it('states each write in one sentence', () => {
    expect(actionConfirmText(escalate, RULE, null, 'idle')).toBe(
      `Open a Security Onion case for the alert of ${RULE}. ${ONE_ALERT_MARK}`,
    );
    // Review 2026-11-13, D2: the escalate of a finding opens a case for the
    // finding. A finding has no alert.
    const finding = { ...escalate, targetType: 'finding' as const, target: 'LFI on 10.20.30.164' };
    expect(actionConfirmText(finding, RULE, null, 'idle')).toBe(
      'Open a Security Onion case for the finding LFI on 10.20.30.164.',
    );
    // The server states the alerts that the case attaches. The row says the same.
    const scope = {
      tool: 'escalate_to_case',
      scope: 'finding' as const,
      count: 3,
      hosts: null,
      held: 2,
      rangeLabel: '',
      sentence: 'Open one Security Onion case for this finding. soc-ai attaches 3 alerts that the finding cites.',
    };
    expect(actionConfirmText(finding, RULE, scope, 'idle')).toBe(scope.sentence);
    // The words of the action card while the server counts the alerts (M4).
    expect(actionConfirmText(finding, RULE, null, 'loading')).toBe(FINDING_CASE_COUNTING);
    expect(actionConfirmText(finding, RULE, null, 'error')).toBe(FINDING_CASE_COUNT_FAILED);
    // NEGATIVE CONTROL: the escalate of an alert counts nothing.
    expect(actionConfirmText(escalate, RULE, null, 'loading')).toBe(
      `Open a Security Onion case for the alert of ${RULE}. ${ONE_ALERT_MARK}`,
    );
    const group = {
      tool: 'ack_alert',
      scope: 'group' as const,
      count: 1,
      hosts: 1,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: '',
    };
    expect(actionConfirmText(ack, RULE, group, 'idle')).toBe(
      `Acknowledge 1 alert of ${RULE} in Security Onion.`,
    );
    expect(actionConfirmText(ack, RULE, { ...group, scope: 'alert' }, 'idle')).toBe(
      `Acknowledge the alert of ${RULE} in Security Onion.`,
    );
    // The grid did not answer the group read: the words of a failed count.
    expect(actionConfirmText(ack, RULE, { ...group, count: null }, 'idle')).toBe(ACK_COUNT_FAILED);
    expect(actionConfirmText(ack, RULE, null, 'loading')).toBe(
      'soc-ai is counting the alerts this acknowledge covers.',
    );
    expect(
      actionConfirmText(
        { ...escalate, type: 'comment', label: 'Add comment', target: 'case-7', targetType: 'case' },
        RULE,
        null,
        'idle',
      ),
    ).toBe('Add a comment to Security Onion case case-7.');
    // A comment with no case names no case of the investigation (V4).
    expect(
      actionConfirmText({ ...escalate, type: 'comment', label: 'Add comment', target: null }, RULE, null, 'idle'),
    ).toBe('Add a comment to a Security Onion case.');
  });
});

describe('the escalate of a blocked finding case', () => {
  const finding: WaitingAction = {
    ...escalate,
    target: 'Exploit chain on a web host',
    targetType: 'finding',
  };

  it('states the blocked sentence, links the investigation and offers no Escalate', () => {
    mount(row({ id: 'INV-F', waitingActions: [{ ...finding, retry: true }] }));
    const line = screen.getByTestId('waiting-action-INV-F-0');
    expect(screen.getByTestId('waiting-action-blocked').textContent).toBe(BLOCKED_CASE_ROW);
    const link = screen.getByTestId('waiting-action-open-investigation');
    expect(link.getAttribute('href')).toBe('/investigation/INV-F');
    expect(screen.queryByRole('button', { name: ACTION_VERB.escalate })).toBeNull();
    // Dismiss stays: it writes nothing to Security Onion.
    expect(screen.getByRole('button', { name: /^Dismiss: / })).toBeTruthy();
    expect(line.textContent).not.toContain('Escalate to case');
    expect(getActionScope).not.toHaveBeenCalled();
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a finding escalate with no retry keeps Escalate and no link', () => {
    mount(row({ id: 'INV-F', waitingActions: [{ ...finding, retry: false }] }));
    expect(screen.getByRole('button', { name: /^Escalate to case: / })).toBeTruthy();
    expect(screen.queryByTestId('waiting-action-blocked')).toBeNull();
    expect(screen.queryByTestId('waiting-action-open-investigation')).toBeNull();
  });
});

// The scope read of an ack row went out after the row left the page. The
// fetch then ran after the test, and the run printed "ECONNREFUSED
// 127.0.0.1:3000" (round 2 integration, point 4).
describe('the scope read of an ack row after the row leaves', () => {
  it('sends no read when the row unmounts before the read starts', async () => {
    getActionScope.mockReset().mockResolvedValue(null);
    const { unmount } = render(
      <MemoryRouter>
        <ToastProvider>
          <WaitingActionLine row={{ id: 'INV-1', name: RULE }} action={ack} onDone={vi.fn()} onRestored={vi.fn()} />
        </ToastProvider>
      </MemoryRouter>,
    );
    unmount();
    await Promise.resolve();
    await Promise.resolve();
    expect(getActionScope).not.toHaveBeenCalled();
  });
});

// Recheck of round 2, RC-CON-09: the list showed two filled buttons on one
// row, "Escalate to case" and "Acknowledge rule". Needs you fills only the
// button of the first line.
describe('WaitingActions: one filled button for one row', () => {
  it('fills the button of the first line only', () => {
    getActionScope.mockReturnValue(new Promise(() => {}));
    mount(row({ waitingActions: [escalate, ack], pendingActions: 2 }));
    const filled = screen.getAllByRole('button').filter((b) => b.getAttribute('data-variant') === 'primary');
    expect(filled).toHaveLength(1);
  });
});

describe('the Dismiss of the demo', () => {
  it('names the Dismiss in the neutral tone and sends no write', async () => {
    mount(row(), { demo: true });
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss/ }));
    const confirm = screen.getByRole('button', { name: /^Confirm dismiss/ });
    await waitFor(() => expect(confirm).toBeEnabled());
    fireEvent.click(confirm);
    expect(dismissAction).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).toBeNull();
    const note = screen.getByTestId('waiting-action-demo-result');
    expect(note.textContent).toBe('The demo records no Dismiss. A live deployment records it, with an undo.');
    expect(note.className).toContain('text-dim');
  });
});

// Panel 1.6.2, M4: a press removed or disabled its own button, and the focus
// fell to the body.
describe('the focus after a write of the row', () => {
  const wrapper = () => screen.getByTestId('waiting-actions-INV-1');
  const press = (el: HTMLElement) => {
    el.focus();
    fireEvent.click(el);
  };

  it.each(['executed', 'error'] as const)('an escalate that ends %s keeps the focus on the row', async (status) => {
    getActionScope.mockResolvedValue({ scope: 'alert', count: 1, sentence: 'S.' });
    executeAction.mockResolvedValue({ status, title: 't', detail: 'd', error: status === 'error' ? 'It failed.' : null });
    const { onDone } = mount(row());
    press(screen.getByRole('button', { name: /^Escalate to case: / }));
    await act(async () => {});
    press(screen.getByRole('button', { name: onRow('Open the case') }));
    expect(wrapper()).toHaveFocus();
    await waitFor(() =>
      status === 'executed' ? expect(onDone).toHaveBeenCalled() : expect(screen.getByText('It failed.')).toBeTruthy(),
    );
    expect(wrapper()).toHaveFocus();
  });

  it('a Dismiss keeps the focus on the row', async () => {
    dismissAction.mockResolvedValue({ dismissed: true, by: 'a', at: '2026-12-20T00:00:00Z' });
    getDismissScope.mockResolvedValue({ leaves: [] });
    const { onDone } = mount(row());
    press(screen.getByRole('button', { name: /^Dismiss: / }));
    const confirm = screen.getByRole('button', { name: onRow('Confirm dismiss') });
    await waitFor(() => expect(confirm).toBeEnabled());
    press(confirm);
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(wrapper()).toHaveFocus();
  });

  it('CONTROL: a press takes no focus from a control outside the row', async () => {
    getActionScope.mockResolvedValue({ scope: 'group', count: 2, sentence: 'S.' });
    executeAction.mockResolvedValue({ status: 'executed', title: 't', detail: 'd' });
    mount(row({ waitingActions: [ack] }));
    await act(async () => {});
    const outside = document.body.appendChild(document.createElement('button'));
    outside.focus();
    fireEvent.click(screen.getByRole('button', { name: /^Acknowledge this alert: / }));
    await act(async () => {});
    expect(outside).toHaveFocus();
    outside.remove();
  });
});
