// The fold of the bulk presses of Needs you (dogfood 2026-12-16).
//
// The toast was the only undo of a bulk press. After a reload or a close of
// the toast, Needs you showed no trace of the press and no undo, and the page
// made no read of GET /bulk/presses. The fold lists the presses of the last
// 7 days: one line for each press with the time, the operator and the result,
// and Undo while the press can be undone.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPress } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
import { BulkPressFold, PRESS_FOLD_DAYS, WEAK_OPTION_HINT, pressFoldWords } from './BulkPressFold';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
  listBulkPresses: vi.fn(),
}));

vi.mock('../../lib/bulkApi', () => api);

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 4,
    state: 'done',
    verb: 'archive',
    by: 'admin',
    at: '2026-12-16T01:20:00Z',
    reason: 'old_no_action',
    note: '',
    done: 1,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

function mount(onDone = vi.fn()) {
  render(
    <ToastProvider>
      <BulkPressFold onDone={onDone} />
    </ToastProvider>,
  );
  return onDone;
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

describe('BulkPressFold', () => {
  it('reads the presses of the last 7 days and states one line for each', async () => {
    const ack = press({ press_id: 3, verb: 'acknowledge', by: 'casey', can_undo: false, alerts: 12, done: 2, count: 2 });
    api.listBulkPresses.mockResolvedValue({ rows: [press(), ack] });
    mount();
    const fold = await screen.findByTestId('needs-you-presses');
    const since = Date.parse(api.listBulkPresses.mock.calls[0][0].since);
    expect(Math.round((Date.now() - since) / 86_400_000)).toBe(PRESS_FOLD_DAYS);
    expect(within(fold).getByText(pressFoldWords(2))).toBeTruthy();
    const lines = within(fold).getAllByTestId('needs-you-press');
    expect(lines.map((l) => l.textContent)).toEqual([
      expect.stringContaining('2026-12-16 01:20 UTC · admin · Archived 1 item.'),
      expect.stringContaining('2026-12-16 01:20 UTC · casey · Acknowledged 12 alerts.'),
    ]);
    // Undo only while the press can be undone. An Acknowledge has none.
    expect(within(lines[0]).getByRole('button', { name: /^Undo: 2026-12-16 01:20 UTC · admin · / })).toBeTruthy();
    expect(within(lines[1]).queryByRole('button', { name: /^Undo/ })).toBeNull();
  });

  it('states the alerts of each rule of an Acknowledge in a closed fold', async () => {
    const ack = press({
      press_id: 3, verb: 'acknowledge', can_undo: false, alerts: 1051, done: 2, count: 2,
      rule_alerts: [{ id: 'ET SCAN rule-a', alerts: 1050 }, { id: 'ET SCAN rule-b', alerts: 1 }],
    });
    api.listBulkPresses.mockResolvedValue({ rows: [press(), ack] });
    mount();
    const fold = await screen.findByTestId('needs-you-presses');
    const [plain, rules] = within(fold).getAllByTestId('needs-you-press');
    // NEGATIVE CONTROL: a press with no count for each rule has no fold.
    expect(within(plain).queryByTestId('press-rule-alerts')).toBeNull();
    const list = within(rules).getByTestId('press-rule-alerts') as HTMLDetailsElement;
    expect(list.open).toBe(false);
    expect(within(list).getByText('Alerts of each rule')).toBeTruthy();
    expect(within(list).getAllByRole('listitem', { hidden: true }).map((l) => l.textContent)).toEqual([
      'ET SCAN rule-a · 1,050 alerts',
      'ET SCAN rule-b · 1 alert',
    ]);
  });

  it('undoes a press from the fold and reads the list again', async () => {
    api.listBulkPresses.mockResolvedValue({ rows: [press()] });
    api.undoBulkPress.mockResolvedValue(press({ press_id: 5, undo_of: 4, can_undo: false }));
    const onDone = mount();
    const fold = await screen.findByTestId('needs-you-presses');
    api.listBulkPresses.mockResolvedValue({ rows: [press({ press_id: 5, undo_of: 4, can_undo: false }), press({ can_undo: false })] });
    fireEvent.click(within(fold).getByRole('button', { name: /^Undo: 2026-12-16 01:20 UTC · admin · / }));
    await waitFor(() => expect(api.undoBulkPress).toHaveBeenCalledWith(4));
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/^Restored 1 item\.$/, { selector: '[data-tone] *' })).toBeTruthy();
    await waitFor(() => expect(api.listBulkPresses).toHaveBeenCalledTimes(2));
  });

  // Visual dogfood 2, NY2-14. The fold also lists the press of one rule row,
  // which is no bulk press.
  it('has a title that holds for each press', () => {
    expect(pressFoldWords(3)).toBe('Presses of the last 7 days · 3');
  });

  it('names the undo of a Dismiss, and keeps Restore for an Archive', async () => {
    const undone = { done: 2, count: 2, can_undo: false };
    api.listBulkPresses.mockResolvedValue({
      rows: [
        press({ press_id: 9, verb: 'restore', undo_of: 7, ...undone }),
        press({ press_id: 8, verb: 'restore', undo_of: 6, ...undone }),
        press({ press_id: 7, verb: 'dismiss', ...undone }),
        press({ press_id: 6, verb: 'archive', ...undone }),
        // The press of this undo is older than 7 days, so its verb is not known.
        press({ press_id: 5, verb: 'restore', undo_of: 1, ...undone }),
      ],
    });
    mount();
    const lines = await screen.findAllByTestId('needs-you-press');
    expect(lines.map((l) => l.textContent?.split(' · ')[2])).toEqual([
      'Undid the dismissal of 2 items.',
      'Restored 2 items.',
      'Dismissed 2 items.',
      'Archived 2 items.',
      'Restored 2 items.',
    ]);
  });

  it('says the same in the message after the Undo of a Dismiss', async () => {
    api.listBulkPresses.mockResolvedValue({ rows: [press({ verb: 'dismiss' })] });
    api.undoBulkPress.mockResolvedValue(press({ press_id: 5, verb: 'restore', undo_of: 4, can_undo: false }));
    mount();
    fireEvent.click(await screen.findByRole('button', { name: /^Undo: / }));
    expect(await screen.findByText('Undid the dismissal of 1 item.', { selector: '[data-tone] *' })).toBeTruthy();
  });

  it('leaves out the instruction of a past press', async () => {
    const hint = `Each open false positive that the press can take has weak evidence. ${WEAK_OPTION_HINT}`;
    const skipped: BulkPress['skipped'] = [{ type: 'rule', id: 'ET SCAN rule-a', reason: 'weak_only', hint }];
    api.listBulkPresses.mockResolvedValue({
      rows: [press({ verb: 'acknowledge', can_undo: false, alerts: 8, done: 1, count: 2, skipped })],
    });
    mount();
    const line = await screen.findByTestId('needs-you-press');
    expect(line.textContent).toMatch(/has weak evidence\.$/);
  });

  it('NEGATIVE CONTROL: no press in 7 days shows no fold', async () => {
    api.listBulkPresses.mockResolvedValue({ rows: [] });
    mount();
    await waitFor(() => expect(api.listBulkPresses).toHaveBeenCalled());
    expect(screen.queryByTestId('needs-you-presses')).toBeNull();
  });
});
