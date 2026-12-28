// The Acknowledge of one rule row reads its plan before the press (visual
// dogfood, NY-04). The button read "Acknowledge 2 false positives" and the
// press took 8 alerts. The label now states the alerts when the pointer or
// the focus reaches the button, and one press writes.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../lib/api';
import { NO_COPY, setDemoCopy } from '../../lib/demoCopy';
import type { BulkPlan, BulkPreview } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
import { RuleAckButton } from './NeedsYouRules';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../../lib/bulkApi', () => api);
vi.mock('../../lib/needsYou', async () => {
  const actual = await vi.importActual<typeof import('../../lib/needsYou')>('../../lib/needsYou');
  return { ...actual, refreshNeedsYou: vi.fn() };
});

const PLAN: BulkPlan = {
  verb: 'acknowledge',
  applies: 1,
  alerts: 9,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
};

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-16T10:15:00Z',
  count: 1,
  total: 1,
  cap: 2000,
  by_type: { rule: 1 },
  digest: 'd',
  sample: [],
  plans: [PLAN],
};

function row(props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) {
  return (
    <ToastProvider>
      <div tabIndex={-1} data-testid="row">
        <RuleAckButton ruleName="ET INFO Telegram" count={2} confident={2} bulkWindow={{}} reasons={[]} {...props} />
        <a href="#rule">Decide on the rule</a>
      </div>
    </ToastProvider>
  );
}
const mount = (props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) => render(row(props));
const ack = () => screen.getByTestId('needs-you-rule-ack') as HTMLButtonElement;
const plans = (plan: Partial<BulkPlan>) => ({ ...PREVIEW, plans: [{ ...PLAN, ...plan }] });
/** The clock of the button, so a test can wait for the time to read a label. */
let now = 1_000_000;
const later = (ms: number) => { now += ms; };

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(plans({ alerts: 8 }));
  vi.spyOn(Date, 'now').mockImplementation(() => now);
});

afterEach(() => {
  vi.restoreAllMocks();
  setDemoCopy(NO_COPY);
});

describe('the count before the press (NY-04)', () => {
  it.each([
    ['the pointer', () => fireEvent.pointerEnter(ack())],
    ['the focus', () => fireEvent.focus(ack())],
  ])('states the alerts when %s reaches the button, and one press writes', async (_name, reach) => {
    api.executeBulk.mockReturnValue(new Promise(() => {}));
    mount();
    expect(ack().textContent).toBe('Acknowledge 2 false positives');
    reach();
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    expect(api.executeBulk).not.toHaveBeenCalled();
    expect(screen.queryByTestId('needs-you-rule-ack-line')).toBeNull();
    later(1_000);
    fireEvent.click(ack());
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    // The press checks the count again: the token is the one of the press.
    expect(api.previewBulk).toHaveBeenCalledTimes(2);
  });

  it('writes nothing on a press before the plan lands, and states the count', async () => {
    let land: (p: BulkPreview) => void = () => {};
    api.previewBulk.mockReturnValue(new Promise((resolve) => { land = resolve; }));
    mount();
    fireEvent.pointerEnter(ack());
    fireEvent.click(ack());
    await act(async () => land(plans({ alerts: 8 })));
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toBe(
      'soc-ai wrote nothing. The rule has 8 alerts to acknowledge. Press again to acknowledge them in Security Onion.',
    );
    expect(api.executeBulk).not.toHaveBeenCalled();
  });

  it('writes nothing on a press at the moment when the label changed', async () => {
    mount();
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    later(100);
    fireEvent.click(ack());
    expect((await screen.findByTestId('needs-you-rule-ack-line')).textContent).toMatch(/^soc-ai wrote nothing\. The rule has 8 alerts/);
    expect(api.executeBulk).not.toHaveBeenCalled();
    // The line states the count, so the next press writes.
    await waitFor(() => expect(ack().disabled).toBe(false));
    api.executeBulk.mockReturnValue(new Promise(() => {}));
    fireEvent.click(ack());
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
  });

  it('writes nothing when the count changed after the read', async () => {
    api.previewBulk.mockResolvedValueOnce(plans({ alerts: 8 })).mockResolvedValue(plans({ alerts: 1 }));
    mount();
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    later(1_000);
    fireEvent.click(ack());
    expect((await screen.findByTestId('needs-you-rule-ack-line')).textContent).toBe(
      'soc-ai wrote nothing. The rule has 1 alert to acknowledge. Press again to acknowledge it in Security Onion.',
    );
    expect(api.executeBulk).not.toHaveBeenCalled();
  });

  it('reads one time for a pointer that comes back, and again after 15 seconds', async () => {
    mount();
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    fireEvent.pointerEnter(ack());
    fireEvent.focus(ack());
    expect(api.previewBulk).toHaveBeenCalledTimes(1);
    later(16_000);
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(2));
  });

  it.each([
    ['a failed read', () => api.previewBulk.mockRejectedValue(new Error('The request timed out.'))],
    ['a grid that did not count', () => api.previewBulk.mockResolvedValue(plans({ alerts: 2, alerts_known: false }))],
    ['a plan with no alert', () => api.previewBulk.mockResolvedValue(plans({ alerts: 0 }))],
  ])('NEGATIVE CONTROL: %s keeps the label, and the press then states the reason', async (_name, answer) => {
    answer();
    mount();
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(1));
    await act(async () => {});
    expect(ack().textContent).toBe('Acknowledge 2 false positives');
    expect(screen.queryByTestId('needs-you-rule-ack-line')).toBeNull();
    fireEvent.click(ack());
    expect(await screen.findByTestId('needs-you-rule-ack-line')).toBeTruthy();
    expect(api.executeBulk).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: the pointer sends no read in the demo with private copies', async () => {
    // A preview makes the private copy of a visitor, so it waits for a press.
    setDemoCopy({ mode: 'open', copy: 'none', endsAt: null });
    mount();
    fireEvent.pointerEnter(ack());
    fireEvent.focus(ack());
    await act(async () => {});
    expect(api.previewBulk).not.toHaveBeenCalled();
  });
});

// The read before the press took the error line of a failed press off the row
// (review of the lane, 2026-12-25). A stopped write can still complete, so its
// message stays until the next press.
describe('the line of a press that failed', () => {
  const STOPPED = 'No answer after 60 seconds. The grid is slow. The change can still complete.';
  const line = () => screen.queryByTestId('needs-you-rule-ack-line')?.textContent;

  /** Reach the button, press it, and refuse the write after `ms`. */
  async function refuse(ms: number, error: Error) {
    let reject: (e: Error) => void = () => {};
    api.executeBulk.mockReturnValueOnce(new Promise((_resolve, no) => { reject = no; }));
    mount();
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 8 alerts'));
    later(1_000);
    fireEvent.click(ack());
    // The row takes the focus at the press (HoldRow of NeedsYou.tsx).
    screen.getByTestId('row').focus();
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    later(ms);
    await act(async () => reject(error));
    await waitFor(() => expect(ack()).toHaveFocus());
    await act(async () => {});
  }

  it.each([1_000, 16_000, 60_000, 91_000])('stays when the write fails after %i ms and the focus comes back', async (ms) => {
    await refuse(ms, new Error(STOPPED));
    expect(line()).toBe(STOPPED);
    // The focus that the console gives back sends no read: one read of the
    // pointer and one of the press.
    expect(api.previewBulk).toHaveBeenCalledTimes(2);
  });

  it('stays when the pointer comes back later, and the label takes the new count', async () => {
    await refuse(100, new ApiError('The audit trail stopped. Press again.', 503, 'audit_stopped'));
    api.previewBulk.mockResolvedValue(plans({ alerts: 9 }));
    later(16_000);
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 9 alerts'));
    expect(line()).toBe('The audit trail stopped. Press again.');
    // The next press takes the line away.
    later(1_000);
    api.executeBulk.mockReturnValue(new Promise(() => {}));
    fireEvent.click(ack());
    expect(line()).toBeUndefined();
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(2));
  });

  it('stays after a slow plan when the press wrote nothing and the focus comes back', async () => {
    let land: (p: BulkPreview) => void = () => {};
    api.previewBulk.mockReturnValueOnce(new Promise((resolve) => { land = resolve; }));
    mount();
    fireEvent.click(ack());
    screen.getByTestId('row').focus();
    later(16_000);
    await act(async () => land(plans({ alerts: 8 })));
    await waitFor(() => expect(ack()).toHaveFocus());
    await act(async () => {});
    expect(line()).toMatch(/^soc-ai wrote nothing\. The rule has 8 alerts/);
    expect(api.previewBulk).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: a later read takes the line of an old count away', async () => {
    mount();
    fireEvent.click(ack());
    await waitFor(() => expect(line()).toMatch(/The rule has 8 alerts/));
    await waitFor(() => expect(ack().disabled).toBe(false));
    api.previewBulk.mockResolvedValue(plans({ alerts: 9 }));
    later(16_000);
    fireEvent.pointerEnter(ack());
    await waitFor(() => expect(ack().textContent).toBe('Acknowledge 9 alerts'));
    expect(line()).toBeUndefined();
  });
});
