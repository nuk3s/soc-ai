// The Acknowledge of one rule row of Needs you after the dogfood (2026-12-16).
//
// * With the grid down the row still read "Acknowledge 9 alerts", and the
//   bulk plan of the same rule read the count as unknown. The row now reads
//   "false positives" and states the unknown count in its hover.
// * The row read "12 with checked evidence" and "Acknowledge 9 alerts" with
//   no reason. The row now states the false positives on the machines of a
//   true positive, which the button leaves out.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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

function mount(props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) {
  render(
    <ToastProvider>
      <RuleAckButton ruleName="ET INFO Telegram" count={9} confident={12} bulkWindow={{}} reasons={[]} {...props} />
    </ToastProvider>,
  );
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(PREVIEW);
});

describe('RuleAckButton with the grid down', () => {
  it('reads "false positives" and states the unknown count', () => {
    mount({ alertsKnown: false });
    const button = screen.getByTestId('needs-you-rule-ack');
    expect(button.textContent).toBe('Acknowledge 9 false positives');
    expect(button.getAttribute('title')).toBe(
      'This writes the acknowledge to Security Onion. No undo exists. The grid did not answer. The alert count is not known.',
    );
  });

  it('NEGATIVE CONTROL: a grid that answers gives a hover with no unknown count', () => {
    mount();
    const button = screen.getByTestId('needs-you-rule-ack');
    expect(button.textContent).toBe('Acknowledge 9 false positives');
    expect(button.getAttribute('title')).toBe('This writes the acknowledge to Security Onion. No undo exists.');
  });
});

describe('RuleAckButton and the count of the grid', () => {
  const plans = (plan: Partial<BulkPlan>) => ({ ...PREVIEW, plans: [{ ...PLAN, ...plan }] });

  it('writes nothing until the label states the alerts of the press', async () => {
    // Walk 2026-12-22: the label counted 1 stored false positive as "1 alert",
    // and the press wrote 25.
    api.previewBulk.mockResolvedValue(plans({ alerts: 25 }));
    mount({ count: 1 });
    const button = screen.getByTestId('needs-you-rule-ack');
    expect(button.textContent).toBe('Acknowledge 1 false positive');
    fireEvent.click(button);
    await waitFor(() => expect(button.textContent).toBe('Acknowledge 25 alerts'));
    expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toBe(
      'soc-ai wrote nothing. The rule has 25 alerts to acknowledge. Press again to acknowledge them in Security Onion.',
    );
    expect(api.executeBulk).not.toHaveBeenCalled();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
  });

  it('states the alert that a feed hit holds open when the press writes none', async () => {
    api.previewBulk.mockResolvedValue(plans({ alerts: 0, held_feed: 1 }));
    mount({ count: 1 });
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    const line = await screen.findByTestId('needs-you-rule-ack-line');
    expect(line.textContent).toMatch(/^The press writes no alert\./);
    expect(line.textContent).toContain('A blocklist or a MISP event lists an indicator of 1 alert.');
    expect(line.textContent).not.toContain('holds no open alert');
    expect(screen.getByTestId('needs-you-rule-ack').getAttribute('title')).toBe(line.textContent);
  });

  it('sends the press of a rule whose alerts are all acknowledged', async () => {
    // Verify 2026-12-22: the label read "Acknowledge 0 alerts" on a button
    // that was off, so the rule stayed in the list.
    api.previewBulk.mockResolvedValue(plans({ alerts: 0 }));
    api.executeBulk.mockResolvedValue({ press_id: 1, verb: 'acknowledge', state: 'done', alerts: 0, done: 1, count: 1, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, undo_of: null });
    mount({ count: 1 });
    const button = screen.getByTestId('needs-you-rule-ack') as HTMLButtonElement;
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toBe(
        'Security Onion holds no open alert of these false positives. The press takes them out of Needs you. Press again to do that.',
      ),
    );
    expect(button.textContent).toBe('Acknowledge 1 false positive');
    // The hover said "This writes the acknowledge to Security Onion."
    expect(button.getAttribute('title')).toBe(screen.getByTestId('needs-you-rule-ack-line').textContent);
    expect(button.disabled).toBe(false);
    expect(api.executeBulk).not.toHaveBeenCalled();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
  });

  it.each([
    [{ alerts: 1 }, 'Acknowledge 1 alert', 'soc-ai wrote nothing. The rule has 1 alert to acknowledge. Press again to acknowledge it in Security Onion.'],
    [
      { alerts: 1, alerts_known: false },
      'Acknowledge 1 false positive',
      'The grid did not answer. The alert count is not known. Press again to acknowledge them.',
    ],
  ])('sends no press after an alert opens under a line of no open alert: %o', async (next, label, words) => {
    // Check 2026-12-22: the plan of 1 alert equals the label of 1 false
    // positive, so the second press wrote an alert that the line denied.
    api.previewBulk.mockResolvedValueOnce(plans({ alerts: 0 })).mockResolvedValue(plans(next));
    api.executeBulk.mockResolvedValue({ press_id: 1, verb: 'acknowledge', state: 'done', alerts: 1, done: 1, count: 1, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, undo_of: null });
    // The grid was down at the read of the row, so the count is stated as
    // unknown before the first press.
    mount({ count: 1, alertsKnown: false });
    const button = screen.getByTestId('needs-you-rule-ack');
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toContain('holds no open alert'),
    );
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toBe(words));
    expect(button.textContent).toBe(label);
    expect(api.executeBulk).not.toHaveBeenCalled();
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
  });

  it('puts the line in a row of its own, and a shorter label keeps the width', async () => {
    // Verify 2026-12-22: the line widened the column of the button, and the
    // button "Decide on the rule" moved about 240 px.
    const width = vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockReturnValue(183);
    api.previewBulk.mockResolvedValue(plans({ alerts: 25 }));
    mount({ count: 1 });
    const button = screen.getByTestId('needs-you-rule-ack');
    fireEvent.click(button);
    const line = await screen.findByTestId('needs-you-rule-ack-line');
    expect(line.className).toContain('basis-full');
    expect(line.className).toContain('order-last');
    expect(button.style.minWidth).toBe('183px');
    width.mockRestore();
  });

  it('reads the width at the press, and not in a later render', async () => {
    // Verify 2026-12-22: in the built console React called the updater of the
    // width after the event, and the null currentTarget removed the page. A
    // new count of the row gives the same order here.
    const width = vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockReturnValue(183);
    api.previewBulk.mockResolvedValue(plans({ alerts: 25 }));
    const row = (count: number) => (
      <ToastProvider>
        <RuleAckButton ruleName="ET INFO Telegram" count={count} confident={12} bulkWindow={{}} reasons={[]} />
      </ToastProvider>
    );
    const { rerender } = render(row(1));
    rerender(row(2));
    const button = screen.getByTestId('needs-you-rule-ack');
    fireEvent.click(button);
    await screen.findByTestId('needs-you-rule-ack-line');
    expect(button.style.minWidth).toBe('183px');
    width.mockRestore();
  });

  it('NEGATIVE CONTROL: a row with no count of its own offers no press', () => {
    // Decision D-27: the reason stands in place of the off button.
    mount({ count: 0 });
    expect(screen.queryByTestId('needs-you-rule-ack')).toBeNull();
    expect(screen.getByTestId('needs-you-rule-ack-reason').textContent).toMatch(/Acknowledge one of them on the Alerts page\.$/);
  });

  it('states an unknown count before the write', async () => {
    api.previewBulk.mockResolvedValue(plans({ alerts_known: false }));
    mount();
    const button = screen.getByTestId('needs-you-rule-ack');
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('needs-you-rule-ack-line').textContent).toBe(
        'The grid did not answer. The alert count is not known. Press again to acknowledge them.',
      ),
    );
    expect(button.textContent).toBe('Acknowledge 9 false positives');
    expect(api.executeBulk).not.toHaveBeenCalled();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
  });
});

describe('RuleAckButton and the machines of a true positive', () => {
  it('states the false positives that the button leaves out', () => {
    mount({ onTruePositive: 3 });
    expect(screen.getByTestId('needs-you-rule-ack-tp').textContent).toBe(
      '3 false positives with checked evidence are on the machines of a true positive. This button leaves them out.',
    );
  });

  it('NEGATIVE CONTROL: no false positive on those machines states nothing', () => {
    mount({ onTruePositive: 0 });
    expect(screen.queryByTestId('needs-you-rule-ack-tp')).toBeNull();
  });
});
