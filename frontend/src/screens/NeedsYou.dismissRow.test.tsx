// The row of a Dismiss on Needs you (second walk on the range 2026-11-23,
// K2). The analyst dismissed the only action of a row. The list read after
// the Dismiss left the item out, the row left the list in about 1 s and the
// list moved. The only Undo was in a toast of 6 s. The row now stays as a
// result row, with the line of the Dismiss and Undo, until the analyst leaves
// the page, as the row of a close with no verdict does (15b1630f). The row
// holds no write button of the dismissed action (24c05653, 2ce75191).
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    getActionScope: vi.fn(),
    executeAction: vi.fn(),
    dismissAction: vi.fn(),
    restoreAction: vi.fn(),
    getDismissScope: vi.fn(),
  };
});
import {
  dismissAction,
  emitNeedsYouChanged,
  executeAction,
  getActionScope,
  getDismissScope,
  getNeedsYouCount,
  getNeedsYouItems,
  restoreAction,
  type NeedsYouItem,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { confirmDismiss } from '../test/confirmDismiss';
import { anyRow, onRow } from '../test/rowNames';

const ESCALATE = {
  investigationId: 'run-tp',
  index: 0,
  actionId: 'a0',
  type: 'escalate',
  label: 'Escalate to case',
  writes: 'Opens a case in Security Onion.',
  target: 'ET EXPLOIT Example Upload Request',
  targetType: 'alert',
  alertCount: 1,
  alertCountFromScope: false,
  executable: true,
  reason: null,
};

const COMMENT = { ...ESCALATE, index: 1, actionId: 'a1', type: 'comment', label: 'Add comment', target: '42', targetType: 'case' };

/** A true positive with one action that the row can execute. */
const TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  since: '2026-08-12T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  confidence: 0.85,
  impact: 'succeeded',
  severity: 'high',
  action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
  actions: [ESCALATE],
  part: 'threat',
  ageGroup: 'older',
};

/** A second true positive after it in the list. */
const OTHER: NeedsYouItem = {
  ...TP,
  id: 'run-two',
  title: 'ET POLICY Example Download',
  href: '/investigation/run-two',
  actions: [{ ...ESCALATE, investigationId: 'run-two', target: 'ET POLICY Example Download' }],
};

// The time of the Dismiss stands in the sentence, as in the line of a mark.
const LINE = 'You dismissed the escalation of ET EXPLOIT Example Upload Request at ';
const UNDO = 'Undo the dismissal';

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

const rows = () => screen.getAllByTestId('needs-you-item');
const titles = () => rows().map((r) => r.querySelector('[data-testid=needs-you-item-title]')?.textContent);

/** Press Dismiss on the line of one action of a true positive, and confirm it.
 *  The row asks first (panel of 1.6.2, M1). The Dismiss wrote on one press
 *  before that (finding queue-13). */
async function dismiss(id: string, index: number) {
  const line = await screen.findByTestId(`waiting-action-${id}-${index}`);
  fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
  await confirmDismiss();
  await waitFor(() => expect(dismissAction).toHaveBeenCalledWith(id, index));
}

beforeEach(() => {
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never);
  vi.mocked(restoreAction).mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never);
  vi.mocked(getActionScope).mockResolvedValue({ tool: 'escalate', scope: 'alert', count: 1, hosts: 1, held: 0, rangeLabel: '', sentence: '', cases: [] } as never);
  vi.mocked(executeAction).mockResolvedValue({ status: 'executed', detail: 'Case opened.', count: 1 } as never);
});

afterEach(() => {
  // Unmount first. Under load the list read of the last write starts in a
  // later task, and that read must not meet a mock with no answer.
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(getActionScope).mockReset();
  vi.mocked(executeAction).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(restoreAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
});

describe('the row of a Dismiss on Needs you', () => {
  // Panel of 1.6.2, M1: the key d and the Investigations list asked before a
  // Dismiss of a true positive, and a press on the row of this page did not.
  it('asks first before it dismisses a true positive, with the focus on Cancel', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, OTHER], total: 2 });
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: /^Dismiss: / }));
    const cancel = await within(line).findByRole('button', { name: onRow('Cancel') });
    await waitFor(() => expect(cancel).toHaveFocus());
    expect(dismissAction).not.toHaveBeenCalled();
    fireEvent.click(cancel);
    expect(within(line).queryByRole('button', { name: anyRow('Confirm dismiss') })).toBeNull();
    expect(dismissAction).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: dismisses an action of another verdict on one press', async () => {
    const nmi: NeedsYouItem = { ...TP, verdict: 'needs_more_info' };
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [nmi, OTHER], total: 2 });
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    fireEvent.click(within(line).getByRole('button', { name: /^Dismiss: / }));
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    expect(screen.queryByRole('button', { name: anyRow('Confirm dismiss') })).toBeNull();
  });

  it('keeps the row in its place with the line of the Dismiss and Undo after each list read', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValue({ items: [OTHER], total: 1 });
    mount();
    await dismiss('run-tp', 0);
    // The list read after the Dismiss leaves the item out.
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    // The page holds the row when that read has landed. The checks below
    // then see the page after the read.
    await waitFor(() => expect(rows()[0]).toHaveAttribute('data-held', 'true'));
    // The total counts the items that wait, so it changes at once.
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    // The row of the Dismiss stays where it was, with its result and Undo.
    expect(titles()).toEqual(['ET EXPLOIT Example Upload Request', 'ET POLICY Example Download']);
    const result = within(rows()[0]).getByTestId('needs-you-item-dismissed');
    expect(result).toHaveTextContent(LINE);
    expect(within(result).getByRole('button', { name: onRow(UNDO) })).toBeEnabled();
    // NEGATIVE CONTROL: the row holds no write button of the dismissed
    // action and states no step. The other row keeps its write button.
    expect(within(rows()[0]).queryByRole('button', { name: /Escalate to case/ })).toBeNull();
    expect(within(rows()[0]).queryByRole('button', { name: /^Dismiss\b/ })).toBeNull();
    expect(within(rows()[0]).queryByTestId('needs-you-item-action')).toBeNull();
    expect(within(rows()[1]).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    // The decided row dims and states no wait: no wait age and no sentence of
    // the wait (finding queue-1). The verdict stays in a calm tone, because it
    // is a fact of the investigation (NY-18, D-26). NEGATIVE CONTROL: no
    // impact, no severity and no confidence.
    const verdict = within(rows()[0]).getByTestId('needs-you-item-decided-verdict');
    expect(verdict).toHaveTextContent(/^True positive$/);
    expect(verdict).toHaveAttribute('data-tone', 'neutral');
    expect(within(rows()[0]).queryByText('High')).toBeNull();
    expect(within(rows()[0]).queryByText(/^Impact/)).toBeNull();
    expect(within(rows()[0]).queryByTestId('needs-you-item-confidence')).toBeNull();
    expect(within(rows()[1]).queryByTestId('needs-you-item-decided-verdict')).toBeNull();
    // The box of a decided row is off (WK-16).
    expect(within(rows()[0]).getByTestId('needs-you-select')).toBeDisabled();
    expect(within(rows()[1]).getByTestId('needs-you-select')).toBeEnabled();
    expect(rows()[0]).toHaveAttribute('data-decided', 'true');
    expect(within(rows()[0]).queryByTestId('needs-you-item-marks')).toBeNull();
    expect(within(rows()[0]).queryByTestId('needs-you-item-age')).toBeNull();
    expect(within(rows()[0]).queryByTestId('needs-you-item-detail')).toBeNull();
    // The receipt is whole at the press: the read adds no sentence, so the
    // undo does not move (decide-y3). The fold of the next load states it.
    expect(result).not.toHaveTextContent('The investigation left Needs you.');
    expect(rows()[1]).not.toHaveAttribute('data-decided');
    expect(within(rows()[1]).getByTestId('needs-you-item-age')).toBeInTheDocument();
    // A later read keeps the row too.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    expect(titles()).toEqual(['ET EXPLOIT Example Upload Request', 'ET POLICY Example Download']);
    expect(within(rows()[0]).getByTestId('needs-you-item-dismissed')).toHaveTextContent(LINE);
    expect(executeAction).not.toHaveBeenCalled();
  });

  it('puts the action back with the Undo of the row, and the list read after the Undo decides the row', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValueOnce({ items: [OTHER], total: 1 })
      .mockResolvedValue({ items: [TP, OTHER], total: 2 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const result = await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    fireEvent.click(within(result).getByRole('button', { name: onRow(UNDO) }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    // The line of the action comes back with its write button.
    const back = await screen.findByTestId('waiting-action-run-tp-0');
    expect(within(back).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.'));
    expect(screen.queryByTestId('needs-you-item-dismissed')).toBeNull();
    expect(titles()).toEqual(['ET EXPLOIT Example Upload Request', 'ET POLICY Example Download']);
  });

  it('NEGATIVE CONTROL: the row of a Dismiss is gone when the analyst opens the page again', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValue({ items: [OTHER], total: 1 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    cleanup();
    mount();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(titles()).toEqual(['ET POLICY Example Download']));
    expect(screen.queryByTestId('needs-you-item-dismissed')).toBeNull();
  });

  it('keeps a row with another waiting action as it is, and only the dismissed line reads as dismissed', async () => {
    const two = { ...TP, actions: [ESCALATE, COMMENT] };
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [two, OTHER], total: 2 })
      .mockResolvedValue({ items: [{ ...two, actions: [COMMENT] }, OTHER], total: 2 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(within(rows()[0]).getByTestId('needs-you-item-dismissed')).toHaveTextContent(LINE));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.');
    // The other action keeps its line and its write button.
    const other = within(rows()[0]).getByTestId('waiting-action-run-tp-1');
    expect(within(other).getByRole('button', { name: /Add comment/ })).toBeEnabled();
    // NEGATIVE CONTROL: the dismissed action has no line with a write button.
    expect(screen.queryByTestId('waiting-action-run-tp-0')).toBeNull();
    expect(within(rows()[0]).queryByRole('button', { name: /Escalate to case/ })).toBeNull();
  });

  it('NEGATIVE CONTROL: shows the line again when a list read after the Dismiss lists the action again', async () => {
    // Another tab put the action back. The server decides, as for a write.
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValueOnce({ items: [OTHER], total: 1 })
      .mockResolvedValue({ items: [TP, OTHER], total: 2 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    const back = await screen.findByTestId('waiting-action-run-tp-0');
    expect(within(back).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
    expect(screen.queryByTestId('needs-you-item-dismissed')).toBeNull();
    expect(restoreAction).not.toHaveBeenCalled();
  });
});

// Review 2026-12-06, decide-f1: after a reload the home page held no record
// and no undo of a Dismiss. The receipt now lasts for the browser session, in
// the closed fold "Decided from this list" at the end of the list.
describe('the receipt of a Dismiss after a reload', () => {
  it('shows in the fold with the same undo, and a stored undo ends it', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, OTHER], total: 2 })
      .mockResolvedValue({ items: [OTHER], total: 1 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await within(rows()[0]).findByTestId('needs-you-item-dismissed');
    // The page holds the row in place: no fold.
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    cleanup();
    mount();
    await waitFor(() => expect(rows()).toHaveLength(1));
    const fold = await screen.findByTestId('needs-you-decided');
    expect(within(fold).getByText('Decided from this list · 1')).toBeInTheDocument();
    const receipt = within(fold).getByTestId('needs-you-decided-receipt');
    expect(receipt).toHaveTextContent(LINE);
    expect(receipt).toHaveTextContent('The investigation left Needs you.');
    // The undo writes the restore of the same action. The write moves the
    // needs-you count, as the API module says.
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP, OTHER], total: 2 });
    vi.mocked(restoreAction).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { dismissed: false, by: 'analyst', at: '2026-11-23T08:38:00Z' } as never;
    });
    fireEvent.click(within(receipt).getByRole('button', { name: onRow(UNDO) }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('run-tp', 0));
    await waitFor(() => expect(screen.queryByTestId('needs-you-decided')).toBeNull());
    await waitFor(() => expect(rows()).toHaveLength(2));
    // NEGATIVE CONTROL: the ended receipt does not come back after a reload.
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [OTHER], total: 1 });
    mount();
    await waitFor(() => expect(rows()).toHaveLength(1));
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
  });

  it('NEGATIVE CONTROL: a Dismiss of one of two actions keeps the listed row and shows no fold', async () => {
    const TWO: NeedsYouItem = { ...TP, actions: [ESCALATE, COMMENT] };
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TWO, OTHER], total: 2 })
      .mockResolvedValue({ items: [{ ...TWO, actions: [COMMENT] }, OTHER], total: 2 });
    mount();
    await dismiss('run-tp', 0);
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    cleanup();
    mount();
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
  });
});
