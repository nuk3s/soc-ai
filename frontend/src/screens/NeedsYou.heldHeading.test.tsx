// The group heading above a row that the page holds (second walk on the
// range 2026-11-23, K6). After a close with no verdict the heading read
// "Other investigations · 0" over the row of the close, with its result and
// Put back. The heading now counts the items that wait and names the rows
// that the analyst decided on this page. The row of a Dismiss is such a row
// too (K2).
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
    closeWithNoVerdict: vi.fn(),
    getInvestigation: vi.fn(),
    dismissAction: vi.fn(),
    getDismissScope: vi.fn(),
  };
});
import {
  closeWithNoVerdict,
  dismissAction,
  emitNeedsYouChanged,
  getDismissScope,
  getInvestigation,
  getNeedsYouCount,
  getNeedsYouItems,
  type NeedsYouItem,
} from '../lib/api';
import type { Investigation } from '../lib/types';
import { ToastProvider } from '../lib/toast';
import { confirmDismiss } from '../test/confirmDismiss';
import { onRow } from '../test/rowNames';

/** A "needs more info" verdict that the row can close. */
const NMI: NeedsYouItem = {
  type: 'investigation',
  id: 'run-nmi',
  title: 'ET POLICY SSH session',
  detail: 'The verdict needs more info.',
  since: '2026-08-12T09:00:00Z',
  href: '/investigation/run-nmi',
  stage: null,
  verdict: 'needs_more_info',
  canCloseNoVerdict: true,
  part: 'threat',
  ageGroup: 'older',
};

/** A true positive with one action that the row can execute. */
const TP: NeedsYouItem = {
  ...NMI,
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  verdict: 'true_positive',
  canCloseNoVerdict: false,
  actions: [
    {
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
    },
  ],
};

const LINE = 'casey closed this item with no verdict at 2026-11-22 20:48 UTC. soc-ai wrote nothing to Security Onion.';

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

const headings = () => screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent);

beforeEach(() => {
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-nmi', canPutBack: true } as unknown as Investigation);
  vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: LINE });
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-tp'] });
  vi.mocked(dismissAction).mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' } as never);
});

afterEach(() => {
  // Unmount first. Under load the list read of the last write starts in a
  // later task, and that read must not meet a mock with no answer.
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(closeWithNoVerdict).mockReset();
  vi.mocked(getInvestigation).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
});

describe('the group heading above a row that the page holds', () => {
  it('counts the items that wait and names the row of a close with no verdict', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI], total: 2 })
      .mockResolvedValue({ items: [TP], total: 1 });
    mount();
    const row = (await screen.findAllByTestId('needs-you-item'))[1];
    expect(headings()).toEqual(['True positive investigations', 'Other investigations']);
    fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict: / }));
    const confirm = within(row).getByTestId('needs-you-item-close-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'An old test of the owner.' } });
    fireEvent.click(within(confirm).getByRole('button', { name: onRow('Close with no verdict') }));
    await waitFor(() => expect(closeWithNoVerdict).toHaveBeenCalledTimes(1));
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(within(screen.getAllByTestId('needs-you-item')[1]).getByTestId('needs-you-item-closed')).toHaveTextContent(LINE);
    // NEGATIVE CONTROL: the heading of a group with no held row names the
    // group only (decide-w4).
    expect(headings()).toEqual([
      'True positive investigations',
      'Other investigations · 0 wait · 1 decided',
    ]);
  });

  it('names the row of a Dismiss, and the heading of another group keeps its count', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI], total: 2 })
      .mockResolvedValue({ items: [NMI], total: 1 });
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    // The Dismiss of a true positive asks first (panel of 1.6.2, M1).
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await confirmDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(headings()).toEqual([
      'True positive investigations · 0 wait · 1 decided',
      'Other investigations',
    ]);
  });

  it('moves the total and the heading at the press, while the read still lists the row (finding queue-20)', async () => {
    // The read after the Dismiss has no answer yet: the page holds the old list.
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [TP, NMI], total: 2 })
      .mockReturnValue(new Promise(() => {}));
    mount();
    const line = await screen.findByTestId('waiting-action-run-tp-0');
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.');
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await confirmDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-tp', 0));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(headings()).toEqual([
      'True positive investigations · 0 wait · 1 decided',
      'Other investigations',
    ]);
  });
});
