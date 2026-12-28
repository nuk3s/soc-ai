// A receipt row of Needs you keeps the place of its press (f1c975ad, lead
// item L-Q1 of round 4). The state updaters of a Dismiss, a write and a close
// read the list of shown rows when React ran them. A read that left the row
// out could render before React ran the updater: the receipt then took place
// 0 and moved to the top of the list. The page now reads the place at the
// press and closes over the value.
//
// The test puts the read between the press and the updater. The Dismiss lands
// in a transition, so React renders the list read of the default lane first
// and runs the updater of the Dismiss after that render.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { startTransition } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    dismissAction: vi.fn(),
    getDismissScope: vi.fn(),
    executeAction: vi.fn(),
    getActionScope: vi.fn(),
    closeWithNoVerdict: vi.fn(),
    getInvestigation: vi.fn(),
  };
});
import {
  closeWithNoVerdict,
  dismissAction,
  emitNeedsYouChanged,
  executeAction,
  getActionScope,
  getInvestigation,
  getDismissScope,
  getNeedsYouCount,
  getNeedsYouItems,
  type NeedsYouItem,
  type NeedsYouItems,
} from '../lib/api';
import { ToastProvider } from '../lib/toast';
import { confirmDismiss } from '../test/confirmDismiss';
import { onRow } from '../test/rowNames';

const ESCALATE = {
  investigationId: 'run-two',
  index: 0,
  actionId: 'a0',
  type: 'escalate',
  label: 'Escalate to case',
  writes: 'Opens a case in Security Onion.',
  target: 'ET POLICY Example Download',
  targetType: 'alert',
  alertCount: 1,
  alertCountFromScope: false,
  executable: true,
  reason: null,
};

/** The first true positive of the group: no action of its own. */
const FIRST: NeedsYouItem = {
  type: 'investigation',
  id: 'run-one',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'The verdict waits.',
  since: '2026-08-12T10:00:00Z',
  href: '/investigation/run-one',
  stage: null,
  verdict: 'true_positive',
  part: 'threat',
  ageGroup: 'older',
};

/** The second true positive: the row of the Dismiss. */
const SECOND: NeedsYouItem = {
  ...FIRST,
  id: 'run-two',
  title: 'ET POLICY Example Download',
  href: '/investigation/run-two',
  actions: [ESCALATE],
};

const titles = () =>
  screen.getAllByTestId('needs-you-item').map((r) => r.querySelector('[data-testid=needs-you-item-title]')?.textContent);

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getDismissScope).mockResolvedValue({ leaves: ['run-two'] });
});

afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(dismissAction).mockReset();
  vi.mocked(getDismissScope).mockReset();
  vi.mocked(executeAction).mockReset();
  vi.mocked(getActionScope).mockReset();
  vi.mocked(closeWithNoVerdict).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

/** A write whose first callback runs when the test calls the returned land. */
function heldWrite(value: unknown): { thenable: never; land: () => void } {
  const held = { land: () => {} };
  const thenable = {
    then(onDone: (v: unknown) => unknown) {
      return new Promise((resolve, reject) => {
        held.land = () => {
          try {
            resolve(onDone(value));
          } catch (e) {
            reject(e);
          }
        };
      });
    },
  } as never;
  return { thenable, land: () => held.land() };
}

/** Mount the page over [FIRST, row]. A second read starts before the press
 *  and answers when the test calls the returned function. */
async function mountWithHeldRead(row: NeedsYouItem) {
  let answer: (v: NeedsYouItems) => void = () => {};
  vi.mocked(getNeedsYouItems)
    .mockResolvedValueOnce({ items: [FIRST, row], total: 2 })
    .mockImplementation(() => new Promise((resolve) => (answer = resolve)));
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
  await waitFor(() => expect(titles()).toEqual([FIRST.title, row.title]));
  act(() => emitNeedsYouChanged());
  await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
  return (v: NeedsYouItems) => answer(v);
}

/** The read lands first, and the write lands after it in a transition. */
async function readThenWrite(answer: (v: NeedsYouItems) => void, land: () => void) {
  await act(async () => {
    answer({ items: [FIRST], total: 1 });
    for (let i = 0; i < 5; i++) await Promise.resolve();
    startTransition(() => land());
  });
}

describe('the place of a receipt row', () => {
  it('keeps the place of the press when a read that leaves the row out renders before the updater', async () => {
    // The Dismiss answers when the test says so. Its first callback runs at
    // once, inside the transition of the test.
    let land: () => void = () => {};
    vi.mocked(dismissAction).mockImplementation(
      () =>
        ({
          then(onDone: (v: unknown) => unknown) {
            return new Promise((resolve, reject) => {
              land = () => {
                try {
                  resolve(onDone({ dismissed: true, by: 'analyst', at: '2026-11-23T08:37:00Z' }));
                } catch (e) {
                  reject(e);
                }
              };
            });
          },
        }) as never,
    );
    let answer: (v: NeedsYouItems) => void = () => {};
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [FIRST, SECOND], total: 2 })
      .mockImplementation(() => new Promise((resolve) => (answer = resolve)));
    render(
      <MemoryRouter initialEntries={['/needs-you']}>
        <ToastProvider>
          <NeedsYou />
        </ToastProvider>
      </MemoryRouter>,
    );
    await waitFor(() => expect(titles()).toEqual([FIRST.title, SECOND.title]));
    // A read starts before the press. Its answer leaves the row out.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const line = screen.getByTestId('waiting-action-run-two-0');
    fireEvent.click(within(line).getByRole('button', { name: /Dismiss/ }));
    await confirmDismiss();
    await waitFor(() => expect(dismissAction).toHaveBeenCalledWith('run-two', 0));
    await act(async () => {
      // The read lands first: its update waits in the default lane. The
      // Dismiss lands after it, in a transition, so React runs its updater
      // in a render after the render of the read.
      answer({ items: [FIRST], total: 1 });
      for (let i = 0; i < 5; i++) await Promise.resolve();
      startTransition(() => land());
    });
    const second = await screen.findByTestId('needs-you-item-dismissed');
    // The receipt stands at the place of the press, after the first row.
    expect(titles()).toEqual([FIRST.title, SECOND.title]);
    expect(screen.getAllByTestId('needs-you-item')[1]).toContainElement(second);
  });

  // Skeptic round 4, L-Q1: no test guarded the updaters of a write and a
  // close with no verdict.
  it('keeps the place of the press for the receipt of an executed write', async () => {
    vi.mocked(getActionScope).mockResolvedValue({
      tool: 'escalate',
      scope: 'alert',
      count: 1,
      hosts: 1,
      held: 0,
      rangeLabel: '',
      sentence: '',
      cases: [],
    } as never);
    const write = heldWrite({ status: 'executed', detail: 'Case opened.', count: 1 });
    vi.mocked(executeAction).mockImplementation(() => write.thenable);
    const answer = await mountWithHeldRead(SECOND);
    const line = screen.getByTestId('waiting-action-run-two-0');
    fireEvent.click(within(line).getByRole('button', { name: /Escalate to case/ }));
    fireEvent.click(await within(line).findByRole('button', { name: onRow('Open the case') }));
    await waitFor(() => expect(executeAction).toHaveBeenCalledWith('run-two', 0, undefined));
    await readThenWrite(answer, write.land);
    const receipt = await screen.findByTestId('needs-you-item-written');
    expect(titles()).toEqual([FIRST.title, SECOND.title]);
    expect(screen.getAllByTestId('needs-you-item')[1]).toContainElement(receipt);
  });

  it('keeps the place of the press for the receipt of a close with no verdict', async () => {
    const NMI: NeedsYouItem = {
      ...FIRST,
      id: 'run-nmi',
      title: 'ET POLICY SSH session',
      href: '/investigation/run-nmi',
      verdict: 'needs_more_info',
      canCloseNoVerdict: true,
    };
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-nmi', canPutBack: true } as never);
    const close = heldWrite({ needsYouCleared: 'casey closed this item with no verdict at 2026-11-22 20:48 UTC.' });
    vi.mocked(closeWithNoVerdict).mockImplementation(() => close.thenable);
    const answer = await mountWithHeldRead(NMI);
    const row = screen.getAllByTestId('needs-you-item')[1];
    fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict: / }));
    const confirm = within(row).getByTestId('needs-you-item-close-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'An old test.' } });
    fireEvent.click(within(confirm).getByRole('button', { name: onRow('Close with no verdict') }));
    await waitFor(() => expect(closeWithNoVerdict).toHaveBeenCalledWith('run-nmi', 'An old test.'));
    await readThenWrite(answer, close.land);
    const receipt = await screen.findByTestId('needs-you-item-closed');
    expect(titles()).toEqual([FIRST.title, NMI.title]);
    expect(screen.getAllByTestId('needs-you-item')[1]).toContainElement(receipt);
  });
});
