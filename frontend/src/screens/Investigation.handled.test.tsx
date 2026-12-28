// "Mark as handled" on the investigation page and in the drawer (owner
// decision 2026-11-23). A true positive with no step that the console can
// write offers the card "Work by hand" by the server field `canMarkHandled`.
// One press writes, with no confirm, and the page reads the investigation
// again. The page then states the line of the server and offers "Put back in
// Needs you" while the mark stands.
//
// One Investigation serves each investigation that the drawer shows. The
// answer of a press belongs to the press, on the investigation of that press
// (review 2026-11-22, C1): a late answer of A shows nothing on B.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MARKED_HANDLED_LINE,
  WORK_BY_HAND_BLOCKED,
  WORK_BY_HAND_BLOCKED_MANY,
  WORK_BY_HAND_KEEP,
  WORK_BY_HAND_NONE,
  WORK_BY_HAND_TEXT,
  workByHandBody,
} from '../components/MarkHandled';
import { DEMO_ACTION_NOTE, DemoProvider } from '../lib/demo';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const markHandled = vi.fn();
const undoHandled = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
  markHandled: (...a: unknown[]) => markHandled(...a),
  undoHandled: (...a: unknown[]) => undoHandled(...a),
}));

import { HANDLED_HEAD, Investigation } from './Investigation';

const LINE_A =
  'casey marked this investigation as handled at 2026-11-23 14:02 UTC. The verdict stays true positive. soc-ai wrote nothing to Security Onion.';
const FAILED = 'soc-ai could not store the change, so it changed nothing. Try again.';

const textAction: RecommendedAction = {
  id: 'a0',
  title: 'Isolate host',
  tag: 'comment',
  rationale: 'Isolate the host.',
  blockedReason: 'soc-ai cannot execute this action type.',
};

const inv = (id: string, over: Partial<Inv> = {}): Inv =>
  ({
    id,
    groupId: `ev-${id}`,
    name: `Rule ${id}`,
    kind: 'suricata',
    host: '10.20.30.5',
    ip: '10.40.50.7',
    verdict: 'true_positive',
    conf: 0.85,
    rationale: 'An exploit.',
    summary: [{ t: 'text', v: 'An exploit.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [textAction],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    canMarkHandled: true,
    canUndoHandled: false,
    needsYouHandled: null,
    ...over,
  }) as Inv;

const mount = (i: Inv, { layout = 'page', demo = false }: { layout?: 'page' | 'drawer'; demo?: boolean } = {}) => {
  const onVerdictApplied = vi.fn();
  render(
    <MemoryRouter>
      <DemoProvider demo={demo}>
        <Investigation inv={i} layout={layout} onVerdictApplied={onVerdictApplied} />
      </DemoProvider>
    </MemoryRouter>,
  );
  return onVerdictApplied;
};

const card = () => screen.getByTestId('work-by-hand');

/** Each request waits until the test answers it. */
type Waiting = { resolve: (v: unknown) => void; reject: (e: unknown) => void };
const waiting = (mock: ReturnType<typeof vi.fn>): Waiting[] => {
  const all: Waiting[] = [];
  mock.mockImplementation(
    () =>
      new Promise((resolve, reject) => {
        all.push({ resolve, reject });
      }),
  );
  return all;
};

beforeEach(() => {
  markHandled.mockReset();
  undoHandled.mockReset();
});

afterEach(() => {
  cleanup();
  markHandled.mockReset();
  undoHandled.mockReset();
});

describe('the card Work by hand', () => {
  it.each(['page', 'drawer'] as const)('states the text actions and the keep sentence in the %s', (layout) => {
    mount(inv('A'), { layout });
    expect(card()).toHaveTextContent('Work by hand');
    expect(card()).toHaveTextContent(WORK_BY_HAND_TEXT);
    expect(card()).toHaveTextContent(WORK_BY_HAND_KEEP);
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
  });

  it.each(['page', 'drawer'] as const)('states the body of a promotion with no action in the %s', (layout) => {
    mount(
      inv('A', {
        kind: 'lead' as Inv['kind'],
        actions: [],
        writeBlockedReason: 'A promoted lead has no Security Onion alert to act on.',
      }),
      { layout },
    );
    expect(card()).toHaveTextContent(WORK_BY_HAND_NONE);
    // NEGATIVE CONTROL: the card of the acknowledge and the escalate stays off.
    expect(screen.queryByText('No automatic action')).toBeNull();
  });

  it('names Mark as handled as the next step of the flow strip', () => {
    mount(inv('A'));
    expect(screen.getByTestId('flow-control-action')).toHaveTextContent('Mark as handled');
  });

  it('NEGATIVE CONTROL: shows no card with no server field', () => {
    mount(inv('A', { canMarkHandled: false }));
    expect(screen.queryByTestId('work-by-hand')).toBeNull();
    expect(screen.getByTestId('flow-control-action')).toHaveTextContent('Add comment');
  });
});

describe('a press of Mark as handled', () => {
  it('writes on one press, states the line of the answer and reads the page again', async () => {
    markHandled.mockResolvedValue({ needsYouHandled: LINE_A, canUndoHandled: true });
    const reload = mount(inv('A'));
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(markHandled).toHaveBeenCalledWith('A');
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    const note = await screen.findByTestId('needs-you-handled');
    expect(note).toHaveAttribute('role', 'note');
    expect(note).toHaveTextContent(LINE_A);
    expect(within(note).getByRole('button', { name: 'Put back in Needs you' })).toBeEnabled();
    expect(screen.queryByRole('button', { name: 'Mark as handled' })).toBeNull();
    // The strip states the step as done, with the line as its title.
    expect(screen.getByTestId('flow-step-action')).toHaveTextContent('handled');
  });

  it('states the console line when the answer holds no line', async () => {
    markHandled.mockResolvedValue({ needsYouHandled: null, canUndoHandled: false });
    mount(inv('A'));
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(await screen.findByTestId('needs-you-handled')).toHaveTextContent(MARKED_HANDLED_LINE);
    expect(screen.queryByRole('button', { name: 'Put back in Needs you' })).toBeNull();
  });

  it('keeps the label and shows the spinner while the request waits (decide-y4)', async () => {
    const writes = waiting(markHandled);
    mount(inv('A'));
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    await waitFor(() => expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeDisabled());
    const pending = within(card()).getByRole('button', { name: 'Mark as handled' });
    expect(pending).toHaveAttribute('aria-busy', 'true');
    expect(pending).not.toHaveTextContent('Marking');
    await act(async () => writes[0].resolve({ needsYouHandled: LINE_A, canUndoHandled: true }));
    expect(screen.getByTestId('needs-you-handled')).toHaveTextContent(LINE_A);
  });

  it('NEGATIVE CONTROL: a failed mark keeps the control and states the error', async () => {
    markHandled.mockRejectedValue(new Error(FAILED));
    const reload = mount(inv('A'));
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(await within(card()).findByRole('alert')).toHaveTextContent(FAILED);
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
    expect(reload).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: the demo sends no request and states the demo note', async () => {
    mount(inv('A'), { demo: true });
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(await within(card()).findByTestId('demo-refusal')).toHaveTextContent(DEMO_ACTION_NOTE);
    expect(markHandled).not.toHaveBeenCalled();
  });
});

describe('the line of a mark that stands', () => {
  it.each(['page', 'drawer'] as const)('states the line and offers the put back in the %s', async (layout) => {
    undoHandled.mockResolvedValue({ needsYouHandled: null, canUndoHandled: false });
    const reload = mount(inv('A', { canMarkHandled: false, canUndoHandled: true, needsYouHandled: LINE_A }), { layout });
    const note = screen.getByTestId('needs-you-handled');
    expect(note).toHaveTextContent(LINE_A);
    // Seam X7: the line is the one receipt of a decision, with the quiet
    // undo of components/ui/Receipt.
    const undo = within(note).getByRole('button', { name: 'Put back in Needs you' });
    expect(undo).toHaveAttribute('data-variant', 'quiet');
    expect(undo).toHaveAttribute('data-key-action', 'undo');
    fireEvent.click(undo);
    await waitFor(() => expect(undoHandled).toHaveBeenCalledWith('A'));
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    // The investigation waits again, and the card offers the mark.
    expect(await within(card()).findByRole('button', { name: 'Mark as handled' })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a refused put back states its reason under the line and keeps the mark', async () => {
    undoHandled.mockRejectedValue(new Error('The mark is older than the newest verdict.'));
    const reload = mount(inv('A', { canMarkHandled: false, canUndoHandled: true, needsYouHandled: LINE_A }));
    const note = screen.getByTestId('needs-you-handled');
    fireEvent.click(within(note).getByRole('button', { name: 'Put back in Needs you' }));
    expect(await within(note).findByRole('alert')).toHaveTextContent('The mark is older than the newest verdict.');
    expect(reload).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: 'Mark as handled' })).toBeNull();
  });

  it('NEGATIVE CONTROL: a line with no put back offers none', () => {
    mount(inv('A', { canMarkHandled: false, canUndoHandled: false, needsYouHandled: LINE_A }));
    expect(screen.getByTestId('needs-you-handled')).toHaveTextContent(LINE_A);
    expect(screen.queryByRole('button', { name: 'Put back in Needs you' })).toBeNull();
    // The mark does not hold the investigation out of Needs you: the strip
    // states no handled step.
    expect(screen.getByTestId('flow-step-action')).not.toHaveTextContent('handled');
  });
});

// ── A write that the promotion blocks (range walk 2026-11-23, F1) ──────────

const PROMOTED_LEAD = 'A promoted lead has no Security Onion alert to act on.';

const blockedEscalate: RecommendedAction = {
  id: 'a0',
  title: 'Escalate to case',
  tag: 'escalate',
  rationale: 'Open a case for the lead.',
  blockedReason: PROMOTED_LEAD,
  blockedCode: 'hunt_kind_no_so_target',
};

const blockedAck: RecommendedAction = {
  ...blockedEscalate,
  id: 'a1',
  title: 'Acknowledge',
  tag: 'ack',
  rationale: 'Close the alert.',
};

const lead = (id: string, over: Partial<Inv> = {}): Inv =>
  inv(id, {
    kind: 'lead' as Inv['kind'],
    actions: [blockedEscalate],
    writeBlockedReason: PROMOTED_LEAD,
    ...over,
  });

describe('the card Work by hand for a write that the promotion blocks', () => {
  it.each(['page', 'drawer'] as const)('states the body of one blocked action in the %s', (layout) => {
    mount(lead('A'), { layout });
    expect(card()).toHaveTextContent(WORK_BY_HAND_BLOCKED);
    expect(card()).toHaveTextContent(
      'soc-ai cannot execute the recommended action for this investigation. Do the work by hand. Then mark the investigation as handled.',
    );
    expect(card()).toHaveTextContent(WORK_BY_HAND_KEEP);
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
  });

  it.each(['page', 'drawer'] as const)('states the plural body of two blocked actions in the %s', (layout) => {
    mount(lead('A', { actions: [blockedEscalate, blockedAck] }), { layout });
    expect(card()).toHaveTextContent(
      'soc-ai cannot execute the recommended actions for this investigation. Do them by hand. Then mark the investigation as handled.',
    );
  });

  it('keeps the Dismiss of the blocked card and states the reason with no write button', () => {
    mount(lead('A'));
    const action = screen.getByTestId('action-card-0');
    expect(within(action).getByRole('button', { name: 'Dismiss this action' })).toBeEnabled();
    // The blocked write is no button, so the block holds one primary: Mark as
    // handled (review 2026-12-05, shell-f1).
    expect(within(action).queryByRole('button', { name: 'Escalate to case' })).toBeNull();
    expect(within(action).getByTestId('action-blocked')).toHaveTextContent(PROMOTED_LEAD);
    const block = screen.getByTestId('investigation-waits');
    expect(block.querySelectorAll('button[data-variant="primary"]')).toHaveLength(1);
    expect(within(block).getByRole('button', { name: 'Mark as handled' })).toHaveAttribute('data-variant', 'primary');
    // The head states the wait by the sentence of Needs you.
    expect(screen.getByTestId('actions-head').textContent).toBe('This true positive waits for a decision.');
    expect(screen.queryByText('Nothing waits on you.')).toBeNull();
    // NEGATIVE CONTROL: the card of the acknowledge and the escalate stays off.
    expect(screen.queryByText('No automatic action')).toBeNull();
  });

  it('names Mark as handled as the next step of the strip, then reads done with the note handled', async () => {
    markHandled.mockResolvedValue({ needsYouHandled: LINE_A, canUndoHandled: true });
    mount(lead('A'));
    expect(screen.getByTestId('flow-control-action')).toHaveTextContent('Mark as handled');
    expect(screen.getByTestId('flow-step-action')).not.toHaveTextContent('Escalate to case');
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(await screen.findByTestId('needs-you-handled')).toHaveTextContent(LINE_A);
    expect(screen.getByTestId('flow-step-action')).toHaveTextContent('handled');
    expect(screen.queryByTestId('flow-control-action')).toBeNull();
  });

  it('NEGATIVE CONTROL: a blocked write with no server field shows no card and no mark step', () => {
    mount(lead('A', { canMarkHandled: false }));
    expect(screen.queryByTestId('work-by-hand')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Mark as handled' })).toBeNull();
    expect(screen.getByTestId('flow-step-action')).not.toHaveTextContent('Mark as handled');
  });

  it('picks the body by the actions of the page', () => {
    expect(workByHandBody([])).toBe(WORK_BY_HAND_NONE);
    expect(workByHandBody([textAction])).toBe(WORK_BY_HAND_TEXT);
    expect(workByHandBody([blockedEscalate])).toBe(WORK_BY_HAND_BLOCKED);
    // A blocked write and a text action: soc-ai can execute neither.
    expect(workByHandBody([blockedEscalate, { ...textAction, id: 'a1', blockedCode: 'not_executable' }])).toBe(
      WORK_BY_HAND_BLOCKED_MANY,
    );
    // NEGATIVE CONTROL: a dismissed action is no action that waits.
    expect(workByHandBody([blockedEscalate, { ...blockedAck, dismissed: true }])).toBe(WORK_BY_HAND_BLOCKED);
  });
});

// ── The late answer ────────────────────────────────────────────────────────

const drawer = { show: (_id: string) => {}, applied: 0, make: inv };

function Drawer() {
  const [shown, setShown] = useState(() => drawer.make('A'));
  drawer.show = (id) => setShown(drawer.make(id));
  return (
    <MemoryRouter>
      <Investigation
        inv={shown}
        layout="drawer"
        onVerdictApplied={() => {
          drawer.applied += 1;
          setShown((s) => drawer.make(s.id));
        }}
      />
    </MemoryRouter>
  );
}

const next = (id: string) =>
  act(async () => {
    drawer.show(id);
  });

describe('the answer of a mark after the drawer moved to another investigation', () => {
  beforeEach(() => {
    drawer.applied = 0;
    drawer.make = inv;
  });

  it('shows nothing of lead A on lead B, each with a blocked escalate', async () => {
    drawer.make = lead;
    const writes = waiting(markHandled);
    render(<Drawer />);
    expect(card()).toHaveTextContent(WORK_BY_HAND_BLOCKED);
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(markHandled).toHaveBeenCalledWith('A');
    await next('B');
    await act(async () => writes[0].resolve({ needsYouHandled: LINE_A, canUndoHandled: true }));
    expect(screen.queryByTestId('needs-you-handled')).toBeNull();
    expect(card()).toHaveTextContent(WORK_BY_HAND_BLOCKED);
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
    // The strip of B still names the mark: the answer of A is not the step of B.
    expect(screen.getByTestId('flow-control-action')).toHaveTextContent('Mark as handled');
    expect(drawer.applied).toBe(0);
  });

  it('shows nothing of A on B when the answer of A arrives', async () => {
    const writes = waiting(markHandled);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    expect(markHandled).toHaveBeenCalledWith('A');
    await next('B');
    // The control of B takes a press: the busy state of A is not on B.
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
    await act(async () => writes[0].resolve({ needsYouHandled: LINE_A, canUndoHandled: true }));
    expect(screen.queryByTestId('needs-you-handled')).toBeNull();
    expect(screen.queryByText(LINE_A)).toBeNull();
    expect(within(card()).getByRole('button', { name: 'Mark as handled' })).toBeEnabled();
    expect(drawer.applied).toBe(0);
  });

  it('shows no failure of A on B', async () => {
    const writes = waiting(markHandled);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    await next('B');
    await act(async () => writes[0].reject(new Error(FAILED)));
    expect(within(card()).queryByRole('alert')).toBeNull();
    expect(screen.queryByText(FAILED)).toBeNull();
  });

  it('NEGATIVE CONTROL: the answer lands on A when the drawer is back on A', async () => {
    const writes = waiting(markHandled);
    render(<Drawer />);
    fireEvent.click(within(card()).getByRole('button', { name: 'Mark as handled' }));
    await next('B');
    await next('A');
    await act(async () => writes[0].resolve({ needsYouHandled: LINE_A, canUndoHandled: true }));
    expect(drawer.applied).toBe(1);
  });
});

// decide-w7 (review 2026-12-06). After a mark the head read "No action
// waits on you." above the blocked Escalate and its Dismiss, and the strip
// read "Action in Security Onion" beside a receipt that says soc-ai wrote
// nothing to Security Onion.
describe('the page while a mark of the work by hand stands', () => {
  const marked = (over: Partial<Inv> = {}) =>
    lead('A', { canMarkHandled: false, canUndoHandled: true, needsYouHandled: LINE_A, ...over });

  it.each(['page', 'drawer'] as const)('states the mark in the head and folds the blocked card in the %s', (layout) => {
    mount(marked(), { layout });
    expect(screen.getByTestId('actions-head').textContent).toBe(HANDLED_HEAD);
    expect(screen.queryByTestId('action-card-0')).toBeNull();
    const fold = screen.getByTestId('locked-actions-fold');
    const toggle = within(fold).getByRole('button', { name: 'Show the locked action' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(toggle.textContent).toBe('Hide the locked action');
    expect(within(fold).getByTestId('action-card-0')).toBeTruthy();
    expect(within(fold).getByRole('button', { name: 'Dismiss this action' })).toBeEnabled();
  });

  it('names the step of the strip Work by hand, with no Security Onion claim', () => {
    mount(marked());
    const step = screen.getByTestId('flow-step-action');
    expect(step).toHaveTextContent('Work by hand');
    expect(step).toHaveTextContent('handled');
    expect(step).not.toHaveTextContent('Security Onion');
  });

  it('counts two locked cards in the label of the fold', () => {
    mount(marked({ actions: [blockedEscalate, blockedAck] }));
    expect(screen.getByRole('button', { name: 'Show the 2 locked actions' })).toBeTruthy();
  });

  it('NEGATIVE CONTROL: before the mark the blocked card shows open, with no fold', () => {
    mount(lead('A'));
    expect(screen.getByTestId('action-card-0')).toBeTruthy();
    expect(screen.queryByTestId('locked-actions-fold')).toBeNull();
    expect(screen.getByTestId('actions-head').textContent).not.toBe(HANDLED_HEAD);
    expect(screen.getByTestId('flow-step-action')).not.toHaveTextContent('Work by hand');
  });

  // A mark with no put back folds the blocked cards too, under the head of
  // the page that nothing waits on (triage-x7).
  it('a mark with no put back folds the blocked cards under Nothing waits on you', () => {
    mount(marked({ canUndoHandled: false }));
    expect(screen.queryByTestId('action-card-0')).toBeNull();
    expect(screen.getByTestId('locked-actions-fold')).toBeTruthy();
    expect(screen.getByTestId('actions-head').textContent).toBe('Nothing waits on you.');
  });
});
