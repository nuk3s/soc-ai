// The rows of a waiting action after the second visual dogfood (lane action-cards).
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SystemState } from '../lib/systemState';
import type { WaitingAction } from '../lib/types';

const executeAction = vi.hoisted(() => vi.fn());
const getActionScope = vi.hoisted(() => vi.fn());
const system = vi.hoisted(() => ({ state: null as unknown }));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  executeAction,
  getActionScope,
  getDismissScope: vi.fn().mockResolvedValue({ leaves: 0, total: 1, stays: ['INV-1'] }),
}));
vi.mock('../lib/systemState', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/systemState')>()),
  useSystemState: () => system.state,
}));

import { DemoProvider } from '../lib/demo';
import { ToastProvider } from '../lib/toast';
import { WaitingActionLine } from './WaitingActions';

const RULE = 'ET MALWARE Test Checkin';
const STOPPED = 'soc-ai cannot write to Security Onion now.';
const NO_COUNT = 'soc-ai cannot count the alerts now.';
const escalate: WaitingAction = {
  id: 'a0', index: 0, type: 'escalate', label: 'Escalate to case', executable: true, reason: null,
  target: RULE, targetType: 'alert', rationale: 'The rule fired (alert.rule_name); the pair is new (tool t_prevalence).',
} as WaitingAction;
const ack = { ...escalate, type: 'ack', label: 'Acknowledge' } as WaitingAction;
const comment = { ...escalate, type: 'comment', label: 'Add comment', target: 'case-7', targetType: 'case', commentText: 'Clean.' } as WaitingAction;

const OK = { ok: true, detail: '' };
const healthy = { health: { es: OK, llm: OK, so: OK, pcap: OK, audit: OK }, preflight: null, healthFailed: false } as unknown as SystemState;
const down = {
  ...healthy,
  health: { ...healthy.health, es: { ok: false, detail: 'refused', kind: 'unreachable' } },
} as unknown as SystemState;

type Props = Parameters<typeof WaitingActionLine>[0];
const line = (action: WaitingAction, over: Partial<Props> = {}, demo = false) => (
  <MemoryRouter>
    <DemoProvider demo={demo}>
      <ToastProvider>
        <div tabIndex={-1} data-testid="row">
          <WaitingActionLine row={{ id: 'INV-1', name: RULE }} action={action} onDone={vi.fn()} onRestored={vi.fn()} buttonsFirst {...over} />
        </div>
      </ToastProvider>
    </DemoProvider>
  </MemoryRouter>
);
const button = (name: RegExp) => screen.getByRole('button', { name });
const confirm = () => screen.getByTestId('waiting-action-confirm');

beforeEach(() => {
  system.state = healthy;
  executeAction.mockReset().mockResolvedValue({ status: 'executed', title: '', detail: 'Done.', error: null, count: 1 });
  getActionScope.mockReset().mockResolvedValue({ scope: 'alert', count: 1, held: 0, sentence: 'One.', pairAlerts: 0 });
});

describe('the reason of a row (CI2-01)', () => {
  it('holds no field name and no tool id, also with no document id', () => {
    render(line(escalate, { buttonsFirst: false }));
    expect(screen.getByTestId('waiting-action-why').textContent).toBe('The rule fired; the pair is new.');
  });
});

describe('a write while Security Onion is down (NY2-05, decision E-05)', () => {
  it('turns the escalate off, with the reason in its hover', () => {
    system.state = down;
    render(line(escalate));
    expect(button(/^Escalate to case: /)).toBeDisabled();
    expect(button(/^Escalate to case: /)).toHaveAttribute('title', STOPPED);
    // The dismissal writes to the store of soc-ai alone.
    expect(button(/^Dismiss/)).toBeEnabled();
  });

  // The decision names the escalate alone. The server refuses the other writes.
  it.each([
    ['a comment', comment, /^Add comment: /],
    ['an acknowledge', ack, /^Acknowledge this alert: /],
  ])('NEGATIVE CONTROL: keeps the button of %s', async (_name, action, name) => {
    system.state = down;
    render(line(action));
    await act(async () => {});
    expect(button(name)).toBeEnabled();
  });

  it('turns the button of an open question off, and Cancel gives the focus to the row', async () => {
    const { rerender } = render(line(escalate));
    fireEvent.click(button(/^Escalate to case: /));
    await waitFor(() => expect(button(/^Open the case/)).toBeEnabled());
    system.state = down;
    rerender(line(escalate));
    expect(button(/^Open the case/)).toBeDisabled();
    expect(button(/^Open the case/)).toHaveAttribute('title', STOPPED);
    fireEvent.click(button(/^Open the case/));
    expect(executeAction).not.toHaveBeenCalled();
    fireEvent.click(button(/^Cancel/));
    expect(screen.getByTestId('row')).toHaveFocus();
    // The fault ends, and the write returns with no reload.
    system.state = healthy;
    rerender(line(escalate));
    expect(button(/^Escalate to case: /)).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a healthy console and the demo keep the button', () => {
    const { unmount } = render(line(escalate));
    expect(button(/^Escalate to case: /)).toBeEnabled();
    // The hover states the write, and no fault.
    expect(button(/^Escalate to case: /)).not.toHaveAttribute('title', STOPPED);
    unmount();
    system.state = down;
    render(line(escalate, {}, true));
    expect(button(/^Escalate to case: /)).toBeEnabled();
  });
});

describe('the question of an escalate with a failed count (NY2-05)', () => {
  it.each([
    ['the read of the console failed', () => Promise.reject(new Error('no answer'))],
    ['the read of the server failed', () => Promise.resolve({ scope: 'alert', count: null, held: 0, sentence: 'S.', pairAlerts: 0 })],
  ])('says that soc-ai cannot count the alerts when %s', async (_name, answer) => {
    getActionScope.mockImplementation(answer);
    render(line(escalate));
    fireEvent.click(button(/^Escalate to case: /));
    await waitFor(() => expect(confirm()).toHaveTextContent(NO_COUNT));
    expect(confirm()).not.toHaveTextContent(`the alert of ${RULE}`);
  });

  it('NEGATIVE CONTROL: a count of one alert names the alert', async () => {
    render(line(escalate));
    fireEvent.click(button(/^Escalate to case: /));
    await act(async () => {});
    expect(confirm()).toHaveTextContent(`Open a Security Onion case for the alert of ${RULE}.`);
    expect(confirm()).not.toHaveTextContent(NO_COUNT);
  });
});

describe('the place of an open question (WK2-07)', () => {
  it('scrolls the question into view, again when the queue effect arrives', async () => {
    const seen: string[] = [];
    const before = Element.prototype.scrollIntoView;
    Element.prototype.scrollIntoView = function (this: Element, arg?: boolean | ScrollIntoViewOptions) {
      if (this.getAttribute('data-testid') === 'waiting-action-confirm') seen.push(JSON.stringify(arg));
    };
    const focus = vi.spyOn(HTMLElement.prototype, 'focus');
    try {
      render(line(escalate));
      // NEGATIVE CONTROL: a row with no question scrolls nothing.
      expect(seen).toEqual([]);
      fireEvent.click(button(/^Dismiss: /));
      expect(seen).toEqual(['{"block":"nearest"}']);
      expect(confirm().className).toContain('scroll-mb-12');
      expect(button(/^Cancel/)).toHaveFocus();
      // The focus alone puts the button on the lower edge of the window.
      expect(focus).toHaveBeenCalledWith({ preventScroll: true });
      await waitFor(() => expect(button(/^Confirm dismiss/)).toBeEnabled());
      expect(seen.length).toBeGreaterThan(1);
    } finally {
      focus.mockRestore();
      Element.prototype.scrollIntoView = before;
    }
  });
});

describe('the name of the Dismiss (CI-28)', () => {
  it('names the action on the row of the Investigations list', () => {
    render(line(escalate, { buttonsFirst: false }));
    expect(button(/^Dismiss this action: the escalation of /)).toHaveTextContent('Dismiss this action');
  });

  it('NEGATIVE CONTROL: the row of Needs you keeps Dismiss', () => {
    render(line(escalate));
    expect(button(/^Dismiss: /).textContent).toBe('Dismiss');
  });
});
