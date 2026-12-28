// One Investigation serves each investigation that the drawer shows, and the
// server numbers the cards by position. The card "a0" of investigation A and
// the card "a0" of investigation B are one key in the state of the component
// (review 2026-11-22, C1). The answer of a write on A arrived after Next and
// landed on the card of B as "Executed by analyst" with the case of A. The
// answer of B was then dropped.
//
// An answer belongs to the press that asked for it, on the investigation of
// that press. The negative controls: the answer of the press on the page
// still lands, and a late answer changes no card of another investigation.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ACK_RULE_NOT_KNOWN, ACK_THIS_ALERT } from '../components/ActionCard';
import { ApiError } from '../lib/api';
import { DISMISS_SCOPE_FAILED, DISMISS_SCOPE_READING } from '../lib/dismissScope';
import { ToastProvider } from '../lib/toast';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const executeAction = vi.fn();
const dismissAction = vi.fn();
const getActionScope = vi.fn();
const getDismissScope = vi.fn();
const ackGroup = vi.fn();
const escalateGroup = vi.fn();
const closeWithNoVerdict = vi.fn();
const putBackInNeedsYou = vi.fn();
const getAuthorizedDraft = vi.fn();
const startHunt = vi.fn();
const requestMoreInfo = vi.fn();
const overrideVerdict = vi.fn();
const createAuthorizedActivity = vi.fn();
const dismissInvestigationError = vi.fn();
const undoInvestigationErrorDismissal = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: (...a: unknown[]) => getActionScope(...a),
  // The read of the count of the settled bar.
  getAckGroupScope: vi.fn().mockResolvedValue({ scope: 'group', count: 2, sentence: 'S.' }),
  getDismissScope: (...a: unknown[]) => getDismissScope(...a),
  executeAction: (...a: unknown[]) => executeAction(...a),
  dismissAction: (...a: unknown[]) => dismissAction(...a),
  ackGroup: (...a: unknown[]) => ackGroup(...a),
  escalateGroup: (...a: unknown[]) => escalateGroup(...a),
  closeWithNoVerdict: (...a: unknown[]) => closeWithNoVerdict(...a),
  putBackInNeedsYou: (...a: unknown[]) => putBackInNeedsYou(...a),
  getAuthorizedDraft: (...a: unknown[]) => getAuthorizedDraft(...a),
  startHunt: (...a: unknown[]) => startHunt(...a),
  requestMoreInfo: (...a: unknown[]) => requestMoreInfo(...a),
  overrideVerdict: (...a: unknown[]) => overrideVerdict(...a),
  createAuthorizedActivity: (...a: unknown[]) => createAuthorizedActivity(...a),
  dismissInvestigationError: (...a: unknown[]) => dismissInvestigationError(...a),
  undoInvestigationErrorDismissal: (...a: unknown[]) => undoInvestigationErrorDismissal(...a),
}));

import { Investigation } from './Investigation';

const CASE_A = 'CASEOFAAAAAAAAAAAAAA';
const DETAIL_A = `soc-ai created case ${CASE_A}. The alert is attached to it and marked escalated.`;
const DETAIL_B = 'soc-ai created case CASEOFBBBBBBBBBBBBBB. The alert is attached to it and marked escalated.';
const REFUSED = 'Security Onion refused the case.';
const escalate: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const acknowledge: RecommendedAction = { id: 'a0', title: 'Acknowledge the alerts', tag: 'ack', rationale: 'Close them.' };
// The server states what the ack covered. Only a group ack hides the rule in
// the Alerts list.
const ACKED = { status: 'executed', title: 'Acknowledge the alerts', detail: 'soc-ai acknowledged 3 alerts.', count: 3, covered: 'group' };

const inv = (id: string, actions: RecommendedAction[]): Inv =>
  ({
    id,
    groupId: `ev-${id}`,
    name: `Rule ${id}`,
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: 'An exploit.',
    summary: [{ t: 'text', v: 'An exploit.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...page.extra,
  }) as Inv;

/** The cards of each investigation, and the drawer that shows one of them. No
 * action gives the bar "No automatic action". `list` sets more than one card,
 * and `extra` sets more fields of each investigation. */
const page = {
  action: escalate as RecommendedAction | null,
  list: null as RecommendedAction[] | null,
  extra: {} as Partial<Inv>,
  show: (_id: string) => {},
  acked: [] as string[],
  reHunts: [] as string[],
  /** The reads that the page asked for after a write. */
  applied: 0,
};
const cards = () => page.list ?? (page.action ? [page.action] : []);

function Drawer() {
  const [shown, setShown] = useState(() => inv('A', cards()));
  page.show = (id) => setShown(inv(id, cards()));
  return (
    <MemoryRouter>
      <Investigation
        inv={shown}
        layout="drawer"
        onVerdictApplied={() => {
          page.applied += 1;
          setShown((s) => inv(s.id, cards()));
        }}
        onAcked={(rule) => page.acked.push(rule)}
        onReHunt={(id) => page.reHunts.push(id)}
      />
    </MemoryRouter>
  );
}

/** Each request waits until the test answers it. */
type Waiting = { resolve: (v: unknown) => void; reject: (e: unknown) => void };
const waiting = (mock: ReturnType<typeof vi.fn>): Waiting[] => {
  const all: Waiting[] = [];
  mock.mockImplementation(
    () => new Promise((resolve, reject) => { all.push({ resolve, reject }); }),
  );
  return all;
};

const card = () => screen.getByTestId('action-card-0');
const pressEscalate = () => {
  fireEvent.click(within(card()).getByRole('button', { name: /Escalate to case/ }));
  fireEvent.click(within(card()).getByRole('button', { name: 'Open the case' }));
};
/** The confirm of an ack holds the press until soc-ai counts the alerts. The
 *  default scope read answers no count, so the press writes the alerts of the
 *  rule, and the label states it (review of the design refresh, N3). */
// The two Acknowledge buttons write at once (bulk-chat round 2). The scope
// read of these tests answers no scope, so the rule button states that the
// count is not known.
const pressAcknowledge = async (name = ACK_RULE_NOT_KNOWN) => {
  await waitFor(() => expect(within(card()).getByRole('button', { name })).toBeEnabled());
  fireEvent.click(within(card()).getByRole('button', { name }));
};
const next = (id: string) => act(async () => { page.show(id); });
const settle = (fn: () => void) => act(async () => { fn(); });
/** The Dismiss confirm holds the press until the server states what the
 *  dismissal does to Needs you (lab round 2026-11-22, EX3a). */
const scopeRead = () =>
  waitFor(() => expect(within(card()).getByRole('button', { name: /Confirm dismiss/ })).toBeEnabled());

beforeEach(() => {
  executeAction.mockReset();
  dismissAction.mockReset();
  ackGroup.mockReset();
  escalateGroup.mockReset();
  getActionScope.mockReset();
  getActionScope.mockResolvedValue(null);
  getDismissScope.mockReset();
  getDismissScope.mockResolvedValue({ leaves: [] });
  closeWithNoVerdict.mockReset();
  putBackInNeedsYou.mockReset();
  getAuthorizedDraft.mockReset();
  startHunt.mockReset();
  requestMoreInfo.mockReset();
  page.action = escalate;
  page.list = null;
  page.extra = {};
  page.acked = [];
  page.reHunts = [];
  page.applied = 0;
  overrideVerdict.mockReset();
  createAuthorizedActivity.mockReset();
  dismissInvestigationError.mockReset();
  undoInvestigationErrorDismissal.mockReset();
});
afterEach(() => {
  vi.useRealTimers();
});

describe('the answer of a write after the drawer moved to another investigation', () => {
  it('keeps the answer of A off the card of B, and shows the answer of B', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    pressEscalate();
    await next('B');
    pressEscalate();
    expect(executeAction.mock.calls.map((c) => c[0])).toEqual(['A', 'B']);
    // The answer of A arrives first. The card of B still waits on its own write.
    await settle(() => writes[0].resolve({ status: 'executed', title: 'Escalate to case', detail: DETAIL_A, count: 1 }));
    expect(card()).toHaveTextContent('Writing to Security Onion');
    expect(card()).not.toHaveTextContent('executed this action');
    expect(card()).not.toHaveTextContent(CASE_A);
    // The answer of B is a refusal, and the card of B states it.
    await settle(() => writes[1].resolve({ status: 'error', title: 'Escalate to case', error: REFUSED }));
    expect(card()).toHaveTextContent(REFUSED);
    expect(within(card()).getByRole('button', { name: /Retry/ })).toBeEnabled();
    expect(card()).not.toHaveTextContent('executed this action');
    expect(card()).not.toHaveTextContent(CASE_A);
  });

  it('leaves the open card of B open when the answer of A arrives', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    pressEscalate();
    await next('B');
    await settle(() => writes[0].resolve({ status: 'executed', title: 'Escalate to case', detail: DETAIL_A, count: 1 }));
    expect(card()).not.toHaveTextContent('executed this action');
    expect(within(card()).queryByTestId('action-result')).toBeNull();
    expect(within(card()).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    // A request that fails late states nothing on the card of B either.
    await next('A');
    pressEscalate();
    await next('B');
    await settle(() => writes[1].reject(new Error('The request timed out.')));
    expect(card()).not.toHaveTextContent('The request timed out.');
    expect(within(card()).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
  });

  it('binds the answer to its press when the drawer returns to the investigation', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    pressEscalate();
    await next('B');
    await next('A');
    pressEscalate();
    expect(executeAction.mock.calls.map((c) => c[0])).toEqual(['A', 'A']);
    // The answer of the first press is no answer of the second press.
    await settle(() => writes[0].resolve({ status: 'error', title: 'Escalate to case', error: REFUSED }));
    expect(card()).toHaveTextContent('Writing to Security Onion');
    expect(card()).not.toHaveTextContent(REFUSED);
    await settle(() => writes[1].resolve({ status: 'executed', title: 'Escalate to case', detail: DETAIL_A, count: 1 }));
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(DETAIL_A);
  });

  it('keeps the answer of a dismissal of A off the card of B', async () => {
    const dismissals = waiting(dismissAction);
    const writes = waiting(executeAction);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    await scopeRead();
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    expect(dismissAction).toHaveBeenCalledWith('A', 0);
    await next('B');
    pressEscalate();
    await settle(() => dismissals[0].resolve({ dismissed: true, by: 'analyst', at: '2026-11-22T20:50:00Z' }));
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
    // The write of B is still in flight, and its answer lands.
    expect(card()).toHaveTextContent('Writing to Security Onion');
    await settle(() => writes[0].resolve({ status: 'executed', title: 'Escalate to case', detail: DETAIL_B, count: 1 }));
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(DETAIL_B);
  });

  it('NEGATIVE CONTROL: the answer of the press on the page lands on its card', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await next('B');
    pressEscalate();
    expect(executeAction.mock.calls.map((c) => c[0])).toEqual(['B']);
    await settle(() => writes[0].resolve({ status: 'executed', title: 'Escalate to case', detail: DETAIL_B, count: 1 }));
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(DETAIL_B);
  });

  it('NEGATIVE CONTROL: a dismissal on the page shows on its card, and a refusal states why', async () => {
    const dismissals = waiting(dismissAction);
    render(<Drawer />);
    await next('B');
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    await scopeRead();
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    await settle(() => dismissals[0].reject(new Error('soc-ai did not store the change. Try again.')));
    expect(within(card()).getByRole('alert')).toHaveTextContent('soc-ai did not store the change. Try again.');
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    await scopeRead();
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    await settle(() => dismissals[1].resolve({ dismissed: true, by: 'analyst', at: '2026-11-22T20:50:00Z' }));
    expect(within(card()).getByTestId('action-dismissed')).toHaveTextContent('Dismissed by analyst');
  });
});

// A group acknowledge covers the rule, and the Alerts list hides the rule
// when the drawer tells it. The guard of the card returned before that call,
// so an answer after Next told the list nothing (review 2026-11-22, C6). The
// list does not poll while the drawer is open, and the rule stayed in it.
describe('the answer of a group acknowledge after the drawer moved to another investigation', () => {
  beforeEach(() => {
    page.action = acknowledge;
  });

  it('tells the Alerts list the rule of A, and leaves the card of B open', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    expect(executeAction).toHaveBeenCalledWith('A', 0, 'group', false, undefined);
    await next('B');
    await settle(() => writes[0].resolve(ACKED));
    expect(page.acked).toEqual(['Rule A']);
    // The fact goes to the list. The card of B shows no write of A.
    expect(card()).not.toHaveTextContent('executed this action');
    expect(within(card()).queryByTestId('action-result')).toBeNull();
    expect(within(card()).getByRole('button', { name: ACK_THIS_ALERT })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the answer on the page tells the list and shows on the card', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    await settle(() => writes[0].resolve(ACKED));
    expect(page.acked).toEqual(['Rule A']);
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(ACKED.detail);
  });

  it('NEGATIVE CONTROL: an acknowledge that failed tells the list nothing', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    await next('B');
    await settle(() => writes[0].resolve({ status: 'error', title: 'Acknowledge the alerts', error: REFUSED }));
    await next('A');
    await pressAcknowledge();
    await next('B');
    await settle(() => writes[1].reject(new Error('The request timed out.')));
    expect(page.acked).toEqual([]);
  });

  it('NEGATIVE CONTROL: an acknowledge of one alert tells the list nothing', async () => {
    getActionScope.mockResolvedValue({
      tool: 'ack_alert',
      scope: 'group',
      count: 3,
      hosts: 1,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: 'Acknowledge 3 alerts of this rule.',
    });
    const writes = waiting(executeAction);
    render(<Drawer />);
    await settle(() => {});
    await pressAcknowledge(ACK_THIS_ALERT);
    expect(executeAction).toHaveBeenCalledWith('A', 0, 'alert', false, undefined);
    await next('B');
    await settle(() => writes[0].resolve({ ...ACKED, detail: 'soc-ai acknowledged 1 alert.', covered: 'alert' }));
    expect(page.acked).toEqual([]);
  });

  // Review of the bar 2026-12-19, finding 3: the rule press sends the count of
  // its label. The server writes nothing when its plan holds another count.
  it('sends the count of the rule button with the group press', async () => {
    getActionScope.mockResolvedValue({
      tool: 'ack_alert',
      scope: 'group',
      count: 3,
      hosts: 1,
      held: 0,
      rangeLabel: 'the last 7 days',
      sentence: 'Acknowledge 3 alerts of this rule.',
    });
    waiting(executeAction);
    render(<Drawer />);
    await settle(() => {});
    await pressAcknowledge('Acknowledge rule · 3 alerts');
    expect(executeAction).toHaveBeenCalledWith('A', 0, 'group', false, undefined, 3);
  });

  // Owner decision 2026-11-23. The press of the group scope fell back to the
  // one alert, because the grid did not answer the group read. The list hid
  // the whole rule while the result stated that no other alert was acked.
  it('tells the list nothing when a group press covered this alert only', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    expect(executeAction).toHaveBeenCalledWith('A', 0, 'group', false, undefined);
    const fallback =
      'Alert acknowledged in Security Onion. soc-ai could not read the other alerts of this rule from the last 7 days. soc-ai acknowledged no other alert.';
    await settle(() => writes[0].resolve({ ...ACKED, detail: fallback, count: 1, covered: 'alert' }));
    expect(page.acked).toEqual([]);
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(fallback);
  });

  // Review 2026-12-12, round 3: the guard read failed_cause, and the server
  // sends no cause when each failure belongs to its own alert. A press that
  // acknowledged 3 of 5 alerts then hid the rule, and 2 alerts stayed open.
  it('tells the list nothing when a group press had a failed write with no shared cause', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    await settle(() =>
      writes[0].resolve({ ...ACKED, detail: 'soc-ai acknowledged 3 of 5 alerts.', count: 3, failed: 2, failed_cause: null }),
    );
    expect(page.acked).toEqual([]);
  });

  it('tells the list nothing when the result states no cover', async () => {
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    await settle(() => writes[0].resolve({ ...ACKED, detail: 'Already executed. soc-ai did not repeat it.', count: null, covered: null }));
    expect(page.acked).toEqual([]);
    // The session user wrote nothing, so the card does not name the user (NY-06).
    expect(card()).toHaveTextContent('Already executed. soc-ai did not repeat it.');
    expect(card()).not.toHaveTextContent('executed this action');
  });
});

// The drawer leaves an investigation and comes back to it before an answer
// (review 2026-11-22, V2 and V3). The answer was bound to an object of the
// page, and the page made a new object on each change of the investigation.
// The answer of A after A, B, A was then dropped, and the card of A offered
// its write again. An answer belongs to the investigation of its press and to
// the last press on its card.
const pressDismiss = async () => {
  fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
  await scopeRead();
  fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
};
const DISMISSED = { dismissed: true, by: 'analyst', at: '2026-11-22T20:50:00Z' };
const NOT_STORED = 'soc-ai did not store the change. Try again.';

describe('the answer of a press after the drawer left the investigation and came back', () => {
  it('shows a dismissal of A on the card of A', async () => {
    const dismissals = waiting(dismissAction);
    render(<Drawer />);
    await pressDismiss();
    await next('B');
    await next('A');
    await settle(() => dismissals[0].resolve(DISMISSED));
    expect(within(card()).getByTestId('action-dismissed')).toHaveTextContent('Dismissed by analyst');
  });

  it('states a failed dismissal of A on the card of A', async () => {
    const dismissals = waiting(dismissAction);
    render(<Drawer />);
    await pressDismiss();
    await next('B');
    await next('A');
    await settle(() => dismissals[0].reject(new Error(NOT_STORED)));
    expect(within(card()).getByRole('alert')).toHaveTextContent(NOT_STORED);
    expect(within(card()).getByRole('button', { name: /Dismiss/ })).toBeEnabled();
  });

  // The Dismiss confirm reads what the press does to Needs you, and holds the
  // press until the read ends (EX3a). The press then takes the card, and its
  // answer binds to the investigation of the press.
  it('NEGATIVE CONTROL: the confirm holds the Dismiss of A until the scope read ends, and the dismissal then shows on A', async () => {
    const scopes = waiting(getDismissScope);
    const dismissals = waiting(dismissAction);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    expect(getDismissScope).toHaveBeenCalledWith([{ id: 'A', index: 0 }]);
    expect(within(card()).getByTestId('dismiss-scope')).toHaveTextContent(DISMISS_SCOPE_READING);
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    expect(dismissAction).not.toHaveBeenCalled();
    // A failed read says so, and the analyst can dismiss.
    await settle(() => scopes[0].reject(new Error('The request timed out.')));
    expect(within(card()).getByTestId('dismiss-scope')).toHaveTextContent(DISMISS_SCOPE_FAILED);
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    expect(dismissAction).toHaveBeenCalledWith('A', 0);
    await next('B');
    await next('A');
    await settle(() => dismissals[0].resolve(DISMISSED));
    expect(within(card()).getByTestId('action-dismissed')).toHaveTextContent('Dismissed by analyst');
  });

  it('shows an acknowledge of A on the card of A', async () => {
    page.action = acknowledge;
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressAcknowledge();
    await next('B');
    await next('A');
    await settle(() => writes[0].resolve(ACKED));
    expect(page.acked).toEqual(['Rule A']);
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(ACKED.detail);
  });

  it('NEGATIVE CONTROL: an answer of A after A, B, A, B changes no card of B', async () => {
    page.action = acknowledge;
    const dismissals = waiting(dismissAction);
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressDismiss();
    await next('B');
    await next('A');
    await next('B');
    await settle(() => dismissals[0].resolve(DISMISSED));
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
    await next('A');
    await pressAcknowledge();
    await next('B');
    await next('A');
    await next('B');
    await settle(() => writes[0].resolve(ACKED));
    expect(card()).not.toHaveTextContent('executed this action');
    expect(within(card()).queryByTestId('action-result')).toBeNull();
    expect(within(card()).getByRole('button', { name: ACK_THIS_ALERT })).toBeEnabled();
  });
});

describe('a Dismiss and a write that overlap on one card', () => {
  beforeEach(() => {
    page.action = acknowledge;
  });

  it('shows the write, because Security Onion did the write', async () => {
    const dismissals = waiting(dismissAction);
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressDismiss();
    await pressAcknowledge();
    expect(executeAction).toHaveBeenCalledWith('A', 0, 'group', false, undefined);
    await settle(() => dismissals[0].resolve(DISMISSED));
    // The write is still in flight, and the card states it.
    expect(card()).toHaveTextContent('Writing to Security Onion');
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
    await settle(() => writes[0].resolve(ACKED));
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(within(card()).getByTestId('action-result')).toHaveTextContent(ACKED.detail);
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
  });

  it('shows the write when the write answers before the dismissal', async () => {
    const dismissals = waiting(dismissAction);
    const writes = waiting(executeAction);
    render(<Drawer />);
    await pressDismiss();
    await pressAcknowledge();
    await settle(() => writes[0].resolve(ACKED));
    await settle(() => dismissals[0].reject(new Error(NOT_STORED)));
    expect(within(card()).getByTestId('action-record')).toHaveTextContent('analyst executed this action.');
    expect(card()).not.toHaveTextContent(NOT_STORED);
  });
});

// The bar "No automatic action" took each answer with no bind (V3). The
// escalate of A answered after Next, and the bar of B read "Opened 1 case for
// Rule A". The end of that request also cleared the state of a press on B.
const bar = () => screen.getByText('No automatic action').parentElement as HTMLElement;
// The Acknowledge writes on one press (owner rule: the console Acknowledge
// never asks first). The escalate asks first.
const pressBar = async (verb: 'Acknowledge' | 'Escalate to case', confirm?: string) => {
  if (verb === 'Acknowledge') {
    // The button is off until its count landed.
    await waitFor(() => expect(within(bar()).getByTestId('settled-ack')).toBeEnabled());
    fireEvent.click(within(bar()).getByTestId('settled-ack'));
    return;
  }
  fireEvent.click(within(bar()).getByRole('button', { name: verb }));
  fireEvent.click(within(bar()).getByRole('button', { name: confirm }));
};
const ACKED_GROUP = { acked: 3, failed: 0, total: 3, capped: false };
const OPENED = { escalated: 1, failed: 0, total: 1, capped: false, cases: [{ id: 'CASE-OF-A' }] };

describe('the answer of the bar "No automatic action" after the drawer moved', () => {
  beforeEach(() => {
    page.action = null;
  });

  it('keeps the answer of A off the bar of B, and keeps the press on B', async () => {
    const escalates = waiting(escalateGroup);
    const acks = waiting(ackGroup);
    render(<Drawer />);
    await pressBar('Escalate to case', 'Confirm escalate');
    await next('B');
    await pressBar('Acknowledge');
    await settle(() => escalates[0].resolve(OPENED));
    expect(within(bar()).queryByTestId('settled-msg')).toBeNull();
    expect(bar()).not.toHaveTextContent('CASE-OF-A');
    expect(within(bar()).getByRole('button', { name: /Acknowledging/ })).toBeDisabled();
    await settle(() => acks[0].resolve(ACKED_GROUP));
    expect(within(bar()).getByTestId('settled-msg')).toHaveTextContent('Acknowledged 3 alerts in Rule B');
    expect(page.acked).toEqual(['Rule B']);
  });

  it('NEGATIVE CONTROL: the answer of A shows on the bar of A after A, B, A', async () => {
    const acks = waiting(ackGroup);
    render(<Drawer />);
    await pressBar('Acknowledge');
    await next('B');
    await next('A');
    await settle(() => acks[0].resolve(ACKED_GROUP));
    expect(within(bar()).getByTestId('settled-msg')).toHaveTextContent('Acknowledged 3 alerts in Rule A');
    expect(page.acked).toEqual(['Rule A']);
  });

  it('tells the Alerts list the acknowledge of A after Next, and leaves the bar of B open', async () => {
    const acks = waiting(ackGroup);
    render(<Drawer />);
    await pressBar('Acknowledge');
    await next('B');
    await settle(() => acks[0].resolve(ACKED_GROUP));
    expect(page.acked).toEqual(['Rule A']);
    expect(within(bar()).queryByTestId('settled-msg')).toBeNull();
    expect(within(bar()).getByTestId('settled-ack')).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the answer of the press on the page shows on its bar', async () => {
    const escalates = waiting(escalateGroup);
    render(<Drawer />);
    await pressBar('Escalate to case', 'Confirm escalate');
    await settle(() => escalates[0].resolve(OPENED));
    expect(within(bar()).getByTestId('settled-msg')).toHaveTextContent('soc-ai opened 1 case for Rule A: CASE-OF-A.');
    // The case exists now, so the bar offers no second one (panel 1.6.2, M8).
    expect(within(bar()).queryByRole('button', { name: /Escalat/ })).toBeNull();
  });
});

// A confirm belongs to the investigation that the analyst opened it on
// (review 2026-11-22, I3). The page keyed each card by its position, and the
// server numbers the cards by position: the card "a0" of A and the card "a0"
// of B were one component. A confirm open on A stayed open after Next and
// showed the facts of B. One press then wrote for B, and the analyst never
// pressed the first button on B. The other controls of the page with a
// confirm or a press in flight close or reset on a change of the
// investigation too. The negative controls: a read of the same investigation
// keeps the open confirm, and its press writes for that investigation.
const GROUP_SCOPE = {
  tool: 'ack_alert',
  scope: 'group',
  count: 3,
  hosts: 1,
  held: 0,
  rangeLabel: 'the last 7 days',
  sentence: 'Acknowledge 3 alerts of this rule.',
};
const NO_CASE = 'This investigation opened no Security Onion case. Escalate the alert first.';
const waitsOnCase: RecommendedAction = {
  id: 'a1',
  title: 'Add case comment',
  tag: 'comment',
  rationale: 'Record the port.',
  blockedCode: 'no_case_for_comment',
  blockedReason: NO_CASE,
};
const writeConfirm = () => within(card()).queryByTestId('action-confirm');

describe('a confirm after the drawer moved to another investigation', () => {
  it('closes the Dismiss confirm of A, and starts no dismissal for B', async () => {
    waiting(dismissAction);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    await scopeRead();
    await next('B');
    expect(within(card()).queryByTestId('dismiss-confirm')).toBeNull();
    expect(within(card()).queryByRole('button', { name: /Confirm dismiss/ })).toBeNull();
    expect(getDismissScope).not.toHaveBeenCalledWith([{ id: 'B', index: 0 }]);
    expect(dismissAction).not.toHaveBeenCalled();
    // A dismissal of B takes a first press on B.
    await pressDismiss();
    expect(dismissAction.mock.calls).toEqual([['B', 0]]);
  });

  // Bulk-chat round 2: an ack opens no confirm, so no confirm of A can stay
  // on B. The rule button of B states the count of B.
  it('shows the two Acknowledge buttons of B with the count of B, and writes nothing for B', async () => {
    page.action = acknowledge;
    getActionScope.mockImplementation(async (id: string) => ({ ...GROUP_SCOPE, count: id === 'A' ? 3 : 7 }));
    waiting(executeAction);
    render(<Drawer />);
    await waitFor(() => expect(within(card()).getByRole('button', { name: 'Acknowledge rule · 3 alerts' })).toBeEnabled());
    await next('B');
    expect(writeConfirm()).toBeNull();
    await waitFor(() => expect(within(card()).getByRole('button', { name: 'Acknowledge rule · 7 alerts' })).toBeEnabled());
    expect(within(card()).queryByRole('button', { name: 'Acknowledge rule · 3 alerts' })).toBeNull();
    expect(executeAction).not.toHaveBeenCalled();
    expect(within(card()).getByRole('button', { name: ACK_THIS_ALERT })).toBeEnabled();
  });

  it('closes the Escalate confirm of A, and opens no case for B', async () => {
    waiting(executeAction);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: /Escalate to case/ }));
    expect(within(card()).getByRole('button', { name: 'Open the case' })).toBeInTheDocument();
    await next('B');
    expect(writeConfirm()).toBeNull();
    expect(within(card()).queryByRole('button', { name: 'Open the case' })).toBeNull();
    expect(executeAction).not.toHaveBeenCalled();
    // A case for B takes a first press on B.
    pressEscalate();
    expect(executeAction.mock.calls.map((c) => c[0])).toEqual(['B']);
  });

  it('closes the escalate confirm that the step of a comment opened on A, also after A, B, A', async () => {
    Element.prototype.scrollIntoView = vi.fn();
    page.list = [escalate, waitsOnCase];
    render(<Drawer />);
    fireEvent.click(screen.getByTestId('action-escalate-first'));
    expect(writeConfirm()).not.toBeNull();
    await next('B');
    expect(writeConfirm()).toBeNull();
    await next('A');
    expect(writeConfirm()).toBeNull();
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('closes the confirm of Close with no verdict of A, and closes nothing for B', async () => {
    page.extra = { verdict: 'needs_more_info', openQuestions: ['Which host sent the file?'], canCloseNoVerdict: true };
    render(<Drawer />);
    fireEvent.click(screen.getByTestId('close-no-verdict'));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'The host is a lab host.' } });
    await next('B');
    expect(screen.queryByTestId('close-no-verdict-confirm')).toBeNull();
    expect(screen.getByTestId('close-no-verdict')).toBeEnabled();
    expect(closeWithNoVerdict).not.toHaveBeenCalled();
  });

  it('keeps a failed Put back of A off the page of B', async () => {
    page.extra = { needsYouCleared: 'An analyst closed this item with no verdict.', canPutBack: true };
    const backs = waiting(putBackInNeedsYou);
    render(<Drawer />);
    fireEvent.click(screen.getByTestId('put-back-in-needs-you'));
    expect(putBackInNeedsYou).toHaveBeenCalledWith('A');
    await next('B');
    expect(screen.getByTestId('put-back-in-needs-you')).toBeEnabled();
    await settle(() => backs[0].reject(new Error('The request timed out.')));
    expect(screen.queryByText('The request timed out.')).toBeNull();
  });

  it('closes the dialog of authorized activity of A', async () => {
    waiting(getAuthorizedDraft);
    render(<Drawer />);
    // The record is an item of the overflow menu of the brief (triage-7).
    fireEvent.click(screen.getByTestId('investigation-more'));
    fireEvent.click(screen.getByTestId('record-authorized'));
    expect(screen.getByTestId('authorized-activity-dialog')).toBeInTheDocument();
    await next('B');
    expect(screen.queryByTestId('authorized-activity-dialog')).toBeNull();
  });

  it('closes the confirm of a re-run of A, and starts no investigation for B', async () => {
    page.extra = {
      resolution: {
        original_verdict: 'false_positive',
        resolved_via: 'manual',
        resolved_by: 'alice',
        resolved_at: new Date().toISOString(),
      },
    };
    render(<Drawer />);
    fireEvent.click(screen.getByRole('button', { name: 'Investigate again' }));
    expect(screen.getByRole('dialog', { name: 'Investigate again' })).toBeInTheDocument();
    await next('B');
    expect(screen.queryByRole('dialog', { name: 'Investigate again' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Replace the analyst verdict' })).toBeNull();
    expect(startHunt).not.toHaveBeenCalled();
  });

  it('closes the confirm of the bar "No automatic action" of A', async () => {
    page.action = null;
    render(<Drawer />);
    fireEvent.click(within(bar()).getByRole('button', { name: 'Escalate to case' }));
    expect(within(bar()).getByTestId('settled-confirm')).toBeInTheDocument();
    await next('B');
    expect(within(bar()).queryByTestId('settled-confirm')).toBeNull();
    expect(escalateGroup).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a read of A keeps the open Dismiss confirm of A, and its press dismisses on A', async () => {
    waiting(dismissAction);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: /Dismiss/ }));
    await scopeRead();
    await next('A');
    await scopeRead();
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
    expect(dismissAction.mock.calls).toEqual([['A', 0]]);
  });

  it('NEGATIVE CONTROL: a read of A keeps the Acknowledge buttons of A, and a press writes for A', async () => {
    page.action = acknowledge;
    getActionScope.mockResolvedValue(GROUP_SCOPE);
    waiting(executeAction);
    render(<Drawer />);
    await settle(() => {});
    await next('A');
    fireEvent.click(within(card()).getByRole('button', { name: ACK_THIS_ALERT }));
    expect(executeAction.mock.calls).toEqual([['A', 0, 'alert', false, undefined]]);
  });

  it('NEGATIVE CONTROL: a read of A keeps the escalate confirm that the step opened, and its press writes for A', async () => {
    Element.prototype.scrollIntoView = vi.fn();
    page.list = [escalate, waitsOnCase];
    waiting(executeAction);
    render(<Drawer />);
    fireEvent.click(screen.getByTestId('action-escalate-first'));
    await next('A');
    fireEvent.click(within(card()).getByRole('button', { name: 'Open the case' }));
    expect(executeAction.mock.calls.map((c) => [c[0], c[1]])).toEqual([['A', 0]]);
  });

  it('NEGATIVE CONTROL: a read of A keeps the confirm of Close with no verdict and its reason', async () => {
    page.extra = { verdict: 'needs_more_info', openQuestions: ['Which host sent the file?'], canCloseNoVerdict: true };
    waiting(closeWithNoVerdict);
    render(<Drawer />);
    fireEvent.click(screen.getByTestId('close-no-verdict'));
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'The host is a lab host.' } });
    await next('A');
    expect(screen.getByLabelText('Reason')).toHaveValue('The host is a lab host.');
    fireEvent.click(within(screen.getByTestId('close-no-verdict-confirm')).getByRole('button', { name: 'Close with no verdict' }));
    expect(closeWithNoVerdict).toHaveBeenCalledWith('A', 'The host is a lab host.');
  });
});

// Review of the design refresh, M3. "Investigate again" and "Re-run
// investigation" start a new investigation. Their state and their answer were
// the state of the drawer, not of the investigation of the press. After Next,
// the button of B read "Starting the investigation" and took no press, the
// failure of A showed on B, and a start of A moved the drawer off B. The two
// starts bind to their press, as the action cards do.
describe('the answer of a new investigation after the drawer moved', () => {
  const NEEDS_INFO = { verdict: 'needs_more_info', openQuestions: ['Which host sent the file?'] } as Partial<Inv>;
  const again = () => screen.getByRole('button', { name: /Investigate again with these questions|Starting the investigation/ });
  const reRun = () => screen.getByRole('button', { name: /^(loading )?(Investigate again|Starting the investigation)$/ });
  const FAILED = 'The grid is down.';
  const refused = () => new ApiError(FAILED, 503);

  beforeEach(() => {
    page.action = null;
  });

  it('frees the Investigate again of B, and keeps a failure of A off B', async () => {
    page.extra = NEEDS_INFO;
    const starts = waiting(requestMoreInfo);
    render(<Drawer />);
    fireEvent.click(again());
    expect(requestMoreInfo).toHaveBeenCalledWith('A');
    expect(again()).toHaveTextContent('Starting the investigation');
    await next('B');
    expect(again()).toHaveTextContent('Investigate again with these questions');
    expect(again()).toBeEnabled();
    await settle(() => starts[0].reject(refused()));
    expect(screen.queryByText(/did not start|refused/)).toBeNull();
    expect(screen.queryByText(new RegExp(FAILED))).toBeNull();
    fireEvent.click(again());
    expect(requestMoreInfo.mock.calls).toEqual([['A'], ['B']]);
  });

  it('keeps the drawer on B when the Investigate again of A starts after Next', async () => {
    page.extra = NEEDS_INFO;
    const starts = waiting(requestMoreInfo);
    render(<Drawer />);
    fireEvent.click(again());
    await next('B');
    await settle(() => starts[0].resolve('A2'));
    expect(page.reHunts).toEqual([]);
  });

  it('frees the Investigate again of B, and keeps a failure of A off B', async () => {
    const starts = waiting(startHunt);
    render(<Drawer />);
    fireEvent.click(reRun());
    expect(startHunt).toHaveBeenCalledWith('ev-A', undefined);
    expect(reRun()).toHaveTextContent('Starting the investigation');
    await next('B');
    expect(reRun()).toHaveTextContent('Investigate again');
    expect(reRun()).toBeEnabled();
    await settle(() => starts[0].reject(refused()));
    expect(screen.queryByText(new RegExp(FAILED))).toBeNull();
  });

  it('keeps the drawer on B when the Investigate again of A starts after Next', async () => {
    const starts = waiting(startHunt);
    render(<Drawer />);
    fireEvent.click(reRun());
    await next('B');
    await settle(() => starts[0].resolve('A2'));
    expect(page.reHunts).toEqual([]);
  });

  // The permalink shows a new report for each address (X6). The report of A
  // closes when the page follows a link to C, and its answer moves the page
  // nowhere.
  it('keeps the page on C when the Investigate again of A answers after the report of A closed', async () => {
    const starts = waiting(startHunt);
    const { unmount } = render(<Drawer />);
    fireEvent.click(reRun());
    unmount();
    await settle(() => starts[0].resolve('A2'));
    expect(page.reHunts).toEqual([]);
  });

  it('NEGATIVE CONTROL: the start of A after A, B, A opens the new investigation, and the button waits on A', async () => {
    page.extra = NEEDS_INFO;
    const starts = waiting(requestMoreInfo);
    render(<Drawer />);
    fireEvent.click(again());
    await next('B');
    await next('A');
    expect(again()).toHaveTextContent('Starting the investigation');
    expect(again()).toBeDisabled();
    await settle(() => starts[0].resolve('A2'));
    expect(page.reHunts).toEqual(['A2']);
  });

  it('NEGATIVE CONTROL: a failed start on the page states why on the page', async () => {
    const starts = waiting(startHunt);
    render(<Drawer />);
    fireEvent.click(reRun());
    await settle(() => starts[0].reject(refused()));
    expect(screen.getByText(new RegExp(FAILED))).toBeInTheDocument();
    expect(reRun()).toBeEnabled();
    page.extra = NEEDS_INFO;
    await next('B');
    const asks = waiting(requestMoreInfo);
    fireEvent.click(again());
    await settle(() => asks[0].reject(refused()));
    expect(screen.getByText(new RegExp(FAILED))).toBeInTheDocument();
  });
});

/** The drawer with the toasts of the shell. */
const Toasted = () => (
  <ToastProvider>
    <Drawer />
  </ToastProvider>
);

// Review of the design refresh, X3. The busy state of Override verdict was one
// flag for each investigation of the drawer, and its answer named no
// investigation. After Cancel and Next, the Confirm of B read "Applying" and
// took no press. A failure of A showed in the dialog of B. A success of A
// closed the dialog of B and stated the verdict of A over B.
describe('the answer of an override after the drawer moved', () => {
  const OVERRIDE_REFUSED = 'soc-ai could not store the override.';
  const RECEIPT_A = 'alice set the verdict to false positive.';
  const confirm = () => screen.getByRole('button', { name: /^(loading )?(Confirm override|Applying)$/ });
  // A true positive that turns into a false positive needs a reason (review
  // 2, B5), so the dialog takes one before the Confirm.
  const REASON = 'A test of the red team.';
  const openOverride = () => {
    fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'false_positive' } });
    fireEvent.change(screen.getByRole('textbox'), { target: { value: REASON } });
  };
  const cancel = () => fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

  beforeEach(() => {
    page.action = null;
  });

  it('frees the Confirm of B, and keeps a failure of A off the dialog of B', async () => {
    const overrides = waiting(overrideVerdict);
    render(<Toasted />);
    openOverride();
    fireEvent.click(confirm());
    expect(overrideVerdict).toHaveBeenCalledWith('A', 'false_positive', REASON);
    expect(confirm()).toHaveTextContent('Applying');
    cancel();
    await next('B');
    openOverride();
    expect(confirm()).toHaveTextContent('Confirm override');
    expect(confirm()).toBeEnabled();
    await settle(() => overrides[0].reject(new Error(OVERRIDE_REFUSED)));
    expect(screen.queryByText(OVERRIDE_REFUSED)).toBeNull();
    fireEvent.click(confirm());
    expect(overrideVerdict.mock.calls.map((c) => c[0])).toEqual(['A', 'B']);
  });

  it('keeps the dialog of B open when the override of A lands after Next', async () => {
    const overrides = waiting(overrideVerdict);
    render(<Toasted />);
    openOverride();
    fireEvent.click(confirm());
    cancel();
    await next('B');
    openOverride();
    await settle(() => overrides[0].resolve({ ok: true, verdict: 'false_positive', confidence: 1, resolvedBy: 'alice' }));
    expect(confirm()).toBeInTheDocument();
    expect(screen.queryByTestId('override-receipt')).toBeNull();
    expect(page.applied).toBe(0);
  });

  it('NEGATIVE CONTROL: the override of A after A, B, A waits on A, then lands on A', async () => {
    const overrides = waiting(overrideVerdict);
    render(<Toasted />);
    openOverride();
    fireEvent.click(confirm());
    cancel();
    await next('B');
    await next('A');
    openOverride();
    expect(confirm()).toHaveTextContent('Applying');
    expect(confirm()).toBeDisabled();
    await settle(() => overrides[0].resolve({ ok: true, verdict: 'false_positive', confidence: 1, resolvedBy: 'alice' }));
    expect(screen.queryByRole('button', { name: /Confirm override|Applying/ })).toBeNull();
    // The receipt of the override shows in the brief of A (triage-3).
    expect((await screen.findByTestId('override-receipt')).textContent).toContain(RECEIPT_A);
    expect(page.applied).toBe(1);
  });

  it('NEGATIVE CONTROL: a failed override on the page states why in its dialog', async () => {
    const overrides = waiting(overrideVerdict);
    render(<Toasted />);
    openOverride();
    fireEvent.click(confirm());
    await settle(() => overrides[0].reject(new Error(OVERRIDE_REFUSED)));
    expect(screen.getByText(OVERRIDE_REFUSED)).toBeInTheDocument();
    expect(confirm()).toHaveTextContent('Confirm override');
    expect(confirm()).toBeEnabled();
  });
});

// Review of the design refresh, X5. The Dismiss of a failed investigation
// named no investigation in its answer. After Next to B, a late answer of A
// stated "Dismissed" on B, and B was not dismissed. A late failure of A put
// its message on B.
describe('the answer of a Dismiss of a failed investigation after the drawer moved', () => {
  const FAILED_RUN = { status: 'error', verdict: 'untriaged', conf: 0 } as Partial<Inv>;
  const DONE = /Status does not count this investigation/;
  const DOWN = 'The grid is down.';
  const dismiss = () => screen.getByRole('button', { name: /^(loading )?(Dismiss this investigation|Dismissing)$/ });

  beforeEach(() => {
    page.action = null;
    page.extra = FAILED_RUN;
  });

  it('states no dismissal on B when the Dismiss of A answers after Next', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    expect(dismissInvestigationError).toHaveBeenCalledWith('A');
    expect(dismiss()).toHaveTextContent('Dismissing');
    await next('B');
    expect(dismiss()).toHaveTextContent(/^Dismiss this investigation$/);
    await settle(() => dismissals[0].resolve({ ok: true }));
    expect(screen.queryByText(DONE)).toBeNull();
    expect(dismiss()).toBeEnabled();
  });

  it('keeps a failed Dismiss of A off B', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    await next('B');
    await settle(() => dismissals[0].reject(new Error(DOWN)));
    expect(screen.queryByText(DOWN)).toBeNull();
    expect(dismiss()).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the Dismiss of A after A, B, A states the dismissal on A', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    await next('B');
    await next('A');
    await settle(() => dismissals[0].resolve({ ok: true }));
    expect(screen.getByText(DONE)).toBeInTheDocument();
  });

  // The owner, 2026-11-24: the line states the actor and the time of the
  // answer. The answer of A names the Dismiss of A, so it shows on A only.
  const BY_CASEY = {
    ok: true,
    errorDismissed: true,
    errorDismissedAt: '2026-11-24T10:02:41+00:00',
    errorDismissedBy: 'casey',
  };

  it('states the actor and the time of the answer of A on A after A, B, A', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    await next('B');
    await next('A');
    await settle(() => dismissals[0].resolve(BY_CASEY));
    expect(screen.getByTestId('error-dismissed')).toHaveTextContent(
      'Dismissed by casey at 2026-11-24 10:02 UTC. Status does not count this investigation.',
    );
  });

  it('NEGATIVE CONTROL: the actor of the answer of A does not show on B', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    await next('B');
    await settle(() => dismissals[0].resolve(BY_CASEY));
    expect(screen.queryByText(/Dismissed by casey/)).toBeNull();
    expect(screen.queryByTestId('error-dismissed')).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed Dismiss on the page states why on the page', async () => {
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(dismiss());
    await settle(() => dismissals[0].reject(new Error(DOWN)));
    expect(screen.getByText(DOWN)).toBeInTheDocument();
    expect(dismiss()).toBeEnabled();
  });
});

// The owner decision of 2026-11-23: the Dismiss offers an Undo. The Undo is a
// press of the card of the Dismiss, so its answer shows only on the
// investigation of the press.
describe('the answer of an Undo of a Dismiss after the drawer moved', () => {
  const DISMISSED_RUN = { status: 'error', verdict: 'untriaged', conf: 0, errorDismissed: true } as Partial<Inv>;
  const DONE = /Status does not count this investigation/;
  const DOWN = 'The grid is down.';
  const undo = () => screen.getByRole('button', { name: 'Undo the dismissal' });
  const dismissShown = () => screen.queryByRole('button', { name: /^(loading )?(Dismiss this investigation|Dismissing)$/ });

  beforeEach(() => {
    page.action = null;
    page.extra = DISMISSED_RUN;
  });

  it('states no Undo result on B when the Undo of A answers after Next', async () => {
    const undos = waiting(undoInvestigationErrorDismissal);
    render(<Drawer />);
    fireEvent.click(undo());
    await waitFor(() => expect(undoInvestigationErrorDismissal).toHaveBeenCalledWith('A'));
    await waitFor(() => expect(undo()).toBeDisabled());
    await next('B');
    await waitFor(() => expect(undo()).toBeEnabled());
    await settle(() => undos[0].resolve({ ok: true }));
    expect(screen.getByText(DONE)).toBeInTheDocument();
    expect(undo()).toBeEnabled();
    expect(dismissShown()).toBeNull();
  });

  it('keeps a failed Undo of A off B', async () => {
    const undos = waiting(undoInvestigationErrorDismissal);
    render(<Drawer />);
    fireEvent.click(undo());
    await next('B');
    await settle(() => undos[0].reject(new Error(DOWN)));
    expect(screen.queryByText(DOWN)).toBeNull();
    expect(screen.getByText(DONE)).toBeInTheDocument();
    expect(undo()).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the Undo of A after A, B, A states the result on A', async () => {
    const undos = waiting(undoInvestigationErrorDismissal);
    render(<Drawer />);
    fireEvent.click(undo());
    await next('B');
    await next('A');
    await settle(() => undos[0].resolve({ ok: true }));
    await waitFor(() => expect(dismissShown()).toBeEnabled());
    expect(screen.queryByText(DONE)).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed Undo on the page states why on the page', async () => {
    const undos = waiting(undoInvestigationErrorDismissal);
    render(<Drawer />);
    fireEvent.click(undo());
    await settle(() => undos[0].reject(new Error(DOWN)));
    expect(await screen.findByText(DOWN)).toBeInTheDocument();
    await waitFor(() => expect(undo()).toBeEnabled());
  });

  it('keeps the answer of a Dismiss of A off B after the Undo of A', async () => {
    const undos = waiting(undoInvestigationErrorDismissal);
    const dismissals = waiting(dismissInvestigationError);
    render(<Drawer />);
    fireEvent.click(undo());
    await settle(() => undos[0].resolve({ ok: true }));
    await waitFor(() => expect(dismissShown()).toBeEnabled());
    fireEvent.click(dismissShown()!);
    await next('B');
    await settle(() => dismissals[0].reject(new Error(DOWN)));
    expect(screen.queryByText(DOWN)).toBeNull();
    expect(undo()).toBeEnabled();
  });
});

// The id of an action is its position. The dismissal of the old "a0" stood on
// the "a0" of the new verdict, with an undo that the server did not have (final
// check of the demo, M2).
describe('the state of a card after an override replaced the actions', () => {
  const ack = { id: 'a0', title: 'Acknowledge alert', tag: 'ack', rationale: 'alice set the verdict.', waits: true };
  const DISMISSED = { dismissed: true, by: 'alice', at: '2026-12-24T03:00:00Z' };
  const dismissCard = async () => {
    fireEvent.click(within(card()).getByRole('button', { name: 'Dismiss this action' }));
    await scopeRead();
    fireEvent.click(within(card()).getByRole('button', { name: /Confirm dismiss/ }));
  };
  /** Store an override whose record holds these actions. */
  const override = async (action: unknown) => {
    fireEvent.click(screen.getByRole('button', { name: /Override verdict/ }));
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'false_positive' } });
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'A test of the red team.' } });
    page.action = action as typeof page.action;
    fireEvent.click(screen.getByRole('button', { name: 'Confirm override' }));
    // The button reads "Applying" from the press on, so its name goes away before
    // the page read the record. The dialog closes after that read.
    await waitFor(() => expect(screen.queryByTestId('override-dialog')).toBeNull());
  };
  beforeEach(() => {
    overrideVerdict.mockResolvedValue({ ok: true, verdict: 'false_positive', confidence: 1, resolvedBy: 'alice' });
  });

  it('shows the new action with its buttons and no dismissal', async () => {
    dismissAction.mockResolvedValue(DISMISSED);
    render(<Toasted />);
    await dismissCard();
    expect(await within(card()).findByTestId('action-dismissed')).toBeInTheDocument();
    await override(ack);
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
    expect(card()).toHaveTextContent('Acknowledge alert');
    expect(within(card()).getByRole('button', { name: 'Dismiss this action' })).toBeEnabled();
  });

  it('drops the message of a dismissal that failed on the old action', async () => {
    dismissAction.mockRejectedValue(new Error('soc-ai did not store the dismissal.'));
    render(<Toasted />);
    await dismissCard();
    expect(await screen.findByText('soc-ai did not store the dismissal.')).toBeInTheDocument();
    await override(ack);
    expect(screen.queryByText('soc-ai did not store the dismissal.')).toBeNull();
  });

  it('keeps an answer that arrives late off the new action', async () => {
    const dismissals = waiting(dismissAction);
    render(<Toasted />);
    await dismissCard();
    await override(ack);
    await settle(() => dismissals[0].resolve(DISMISSED));
    expect(within(card()).queryByTestId('action-dismissed')).toBeNull();
  });

  it('shows no write of the old action as done on the new one', async () => {
    executeAction.mockResolvedValue({ status: 'executed', title: 'Escalate to case', detail: DETAIL_A, count: 1 });
    render(<Toasted />);
    pressEscalate();
    await waitFor(() => expect(card()).toHaveTextContent('executed this action'));
    await override(ack);
    expect(card()).not.toHaveTextContent('executed this action');
  });

  // The server keeps a dismissal by the whole content of the action. The case
  // text is a part of it that the page does not get.
  it.each([
    ['the server keeps', true],
    ['the server does not keep', false],
  ])('reads the record for the same action again: a dismissal that %s', async (_case, kept) => {
    dismissAction.mockResolvedValue(DISMISSED);
    render(<Toasted />);
    await dismissCard();
    await within(card()).findByTestId('action-dismissed');
    await override({ ...page.action!, ...(kept ? { dismissed: true, dismissedBy: 'alice', dismissedAt: DISMISSED.at } : {}) });
    expect(within(card()).queryAllByTestId('action-dismissed')).toHaveLength(kept ? 1 : 0);
  });
});
