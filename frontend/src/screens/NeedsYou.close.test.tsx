// "Close with no verdict" on a row of Needs you (lab round 2026-11-22, EX4).
// An investigation with no settled verdict leaves the queue with a reason.
// The press and the form write and do not open the item. The row shows the
// control by the field of the server, so a true positive offers none.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    closeWithNoVerdict: vi.fn(),
    putBackInNeedsYou: vi.fn(),
    getInvestigation: vi.fn(),
  };
});
import {
  ApiError,
  closeWithNoVerdict,
  emitNeedsYouChanged,
  getInvestigation,
  getNeedsYouCount,
  getNeedsYouItems,
  putBackInNeedsYou,
  type NeedsYouItem,
} from '../lib/api';
import type { Investigation } from '../lib/types';
import { ToastProvider } from '../lib/toast';
import { forbiddenWords } from '../test/analystWords';
import { flushEffects } from '../test/flushEffects';
import { readReceipts } from '../lib/sessionReceipts';
import { anyRow, onRow } from '../test/rowNames';

const NMI: NeedsYouItem = {
  type: 'investigation',
  id: 'run-nmi',
  title: 'ET POLICY SSH session',
  detail: 'The verdict needs more info.',
  since: '2026-08-12T09:00:00Z',
  eventAt: '2026-08-12T09:00:00Z',
  href: '/investigation/run-nmi',
  stage: null,
  verdict: 'needs_more_info',
  canCloseNoVerdict: true,
};

const TP: NeedsYouItem = {
  ...NMI,
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: '1 recommended action waits.',
  href: '/investigation/run-tp',
  verdict: 'true_positive',
  canCloseNoVerdict: false,
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <Routes>
        <Route path="/needs-you" element={<NeedsYou />} />
        <Route path="/investigation/:id" element={<p>investigation page</p>} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [NMI, TP], total: 2 });
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-nmi', canPutBack: true } as unknown as Investigation);
});

afterEach(() => {
  // Unmount first. Under load the list read of the last write starts in a
  // later task, and that read must not meet a mock with no answer.
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(closeWithNoVerdict).mockReset();
  vi.mocked(putBackInNeedsYou).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

/** The line of the server after a close, as the investigation page states it. */
const LINE =
  'casey closed this item with no verdict at 2026-11-22 20:48 UTC. Reason: An old test of the owner. soc-ai wrote nothing to Security Onion.';

/** Mount the page with toasts, and close the row of NMI with a reason. */
async function closeRow() {
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <Routes>
          <Route path="/needs-you" element={<NeedsYou />} />
          <Route path="/investigation/:id" element={<p>investigation page</p>} />
        </Routes>
      </ToastProvider>
    </MemoryRouter>,
  );
  const rows = await screen.findAllByTestId('needs-you-item');
  const row = rows.find((r) => r.textContent?.includes('ET POLICY SSH session'))!;
  fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict: / }));
  const confirm = within(row).getByTestId('needs-you-item-close-confirm');
  fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'An old test of the owner.' } });
  fireEvent.click(within(confirm).getByRole('button', { name: onRow('Close with no verdict') }));
  await waitFor(() => expect(closeWithNoVerdict).toHaveBeenCalledWith('run-nmi', 'An old test of the owner.'));
  return row;
}

const toasts = () => screen.queryByRole('region', { name: 'Notifications' });

// Review 2026-11-23, M7: the row dropped the line of the close and showed a
// live "Close with no verdict" again until the list read landed, and after a
// failed read. A second press got a 409. Nothing on the page offered "Put
// back in Needs you", while the investigation page states the line and the
// put back by the field `canPutBack`.
describe('the result of a close on a row of Needs you', () => {
  it('states the line of the close, offers Put back by the server field, and no second close', async () => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: LINE });
    vi.mocked(putBackInNeedsYou).mockResolvedValue({ needsYouCleared: null });
    const row = await closeRow();
    const note = await within(row).findByTestId('needs-you-item-closed');
    expect(note).toHaveTextContent(LINE);
    expect(within(row).queryByRole('button', { name: /^Close with no verdict\b/ })).toBeNull();
    // The server decides the put back. The row reads the investigation once.
    await waitFor(() => expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    expect(getInvestigation).toHaveBeenCalledWith('run-nmi');
    // The receipt of the row is the one closure: no toast (finding queue-3).
    expect(toasts()).toBeNull();
    expect(row).toHaveAttribute('data-decided', 'true');
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
    // NEGATIVE CONTROL: the item waits again, and the row offers the close again.
    await waitFor(() => expect(within(row).queryByTestId('needs-you-item-closed')).toBeNull());
    expect(within(row).getByRole('button', { name: /^Close with no verdict: / })).toBeInTheDocument();
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('puts the item back from the receipt after the row left the list', async () => {
    // The close moves the needs-you count, and the list read drops the item.
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce({ items: [NMI, TP], total: 2 }).mockResolvedValue({ items: [TP], total: 1 });
    vi.mocked(closeWithNoVerdict).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { needsYouCleared: LINE };
    });
    vi.mocked(putBackInNeedsYou).mockResolvedValue({ needsYouCleared: null });
    await closeRow();
    // The list read leaves the item out. The row stays as the result of the
    // close until the analyst leaves the page (walk 2026-11-23, Q7).
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(2);
    const note = within(screen.getAllByTestId('needs-you-item')[0]).getByTestId('needs-you-item-closed');
    await waitFor(() => expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
    // The put back reads the list again, and the server decides the row.
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1));
  });

  it('NEGATIVE CONTROL: offers no put back when the server says the item does not wait again', async () => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: LINE });
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-nmi', canPutBack: false } as unknown as Investigation);
    const row = await closeRow();
    const note = await within(row).findByTestId('needs-you-item-closed');
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('run-nmi'));
    expect(note).toHaveTextContent(LINE);
    expect(within(note).queryByRole('button', { name: anyRow('Put back in Needs you') })).toBeNull();
    expect(toasts()).toBeNull();
    // The headline opens the investigation, whose page states the line.
    fireEvent.click(within(row).getAllByRole('link')[0]);
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
    expect(putBackInNeedsYou).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a failed close keeps the form and states the error', async () => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new Error('This item is closed already. Open the investigation to see who closed it.'));
    const row = await closeRow();
    expect(await within(row).findByRole('alert')).toHaveTextContent('This item is closed already.');
    expect(within(row).queryByTestId('needs-you-item-closed')).toBeNull();
    expect(getInvestigation).not.toHaveBeenCalled();
  });
});

// Browser walk 2026-11-23, Q7: the row stated its result for about 0.5 s.
// The list read after the close removed it, the list became shorter and the
// view moved. The row now stays as a result row, with its line and its put
// back, until the analyst leaves the page. The counts change at once.
describe('the result row of a close stays until the analyst leaves the page', () => {
  // The two items with the step of each row.
  const NMI_STEP: NeedsYouItem = {
    ...NMI,
    action: { label: 'Decide on the verdict', writes: 'soc-ai stores the verdict. Nothing goes to Security Onion.' },
  };
  const TP_STEP: NeedsYouItem = {
    ...TP,
    action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
  };

  /** The list before the close, then the list with no item of the close. */
  function dropAfterClose() {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [NMI_STEP, TP_STEP], total: 2 })
      .mockResolvedValue({ items: [TP_STEP], total: 1 });
    // Each write moves the needs-you count, as the API module says.
    vi.mocked(closeWithNoVerdict).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { needsYouCleared: LINE };
    });
    vi.mocked(putBackInNeedsYou).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { needsYouCleared: null };
    });
  }

  it('keeps the row in its place with the line and Put back after each list read', async () => {
    dropAfterClose();
    await closeRow();
    // The close moves the needs-you count, and the list reads again.
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    // The total changes at once. The part heading names the part with no
    // count: the header states it (finding system-4).
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(screen.getAllByTestId('needs-you-part-heading').map((h) => h.textContent)).toEqual(['Threat decisions']);
    // The row of the close stays where it was, with its result.
    let rows = screen.getAllByTestId('needs-you-item');
    expect(rows.map((r) => r.querySelector('[data-testid=needs-you-item-title]')?.textContent)).toEqual([
      'ET POLICY SSH session',
      'ET EXPLOIT Example Upload Request',
    ]);
    const note = within(rows[0]).getByTestId('needs-you-item-closed');
    expect(note).toHaveTextContent(LINE);
    await waitFor(() => expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    // NEGATIVE CONTROL: the row offers no second close and states no step.
    expect(within(rows[0]).queryByRole('button', { name: /^Close with no verdict\b/ })).toBeNull();
    expect(within(rows[0]).queryByTestId('needs-you-item-action')).toBeNull();
    expect(within(rows[1]).getByTestId('needs-you-item-action')).toBeInTheDocument();
    // A later read keeps the row too.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    rows = screen.getAllByTestId('needs-you-item');
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByTestId('needs-you-item-closed')).toHaveTextContent(LINE);
    // The total counts the items that wait, and the closed item waits no more.
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
  });

  // The row of the close leaves the list when the analyst opens the page
  // again. The receipt stays in the fold "Decided from this list" with its
  // put back, so a reload keeps the record and the undo (decide-f1).
  it('NEGATIVE CONTROL: the row of the close leaves the list after a reload, and the fold keeps its receipt', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const live = await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    await waitFor(() => expect(within(live).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    // The page holds the row in place: the fold does not repeat it.
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    cleanup();
    mount();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1));
    expect(within(screen.getByTestId('needs-you-list')).queryByText('ET POLICY SSH session')).toBeNull();
    const fold = await screen.findByTestId('needs-you-decided');
    expect(fold).not.toHaveAttribute('open');
    expect(within(fold).getByText('Decided from this list · 1')).toBeInTheDocument();
    const row = within(fold).getByTestId('needs-you-decided-item');
    expect(within(row).getByRole('link', { name: 'ET POLICY SSH session' })).toHaveAttribute('href', '/investigation/run-nmi');
    expect(within(row).getByTestId('needs-you-decided-receipt')).toHaveTextContent(LINE);
    // The same undo write as the row receipt. A stored undo ends the receipt.
    let answer: (list: { items: NeedsYouItem[]; total: number }) => void = () => {};
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    const undo = within(row).getByRole('button', { name: onRow('Put back in Needs you') });
    undo.focus();
    fireEvent.click(undo);
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
    // The status line takes the place of the row, so the head of the fold takes the focus.
    await within(fold).findByTestId('needs-you-decided-back');
    expect(fold.querySelector('summary')).toHaveFocus();
    await act(async () => answer({ items: [NMI_STEP, TP_STEP], total: 2 }));
    await waitFor(() => expect(screen.queryByTestId('needs-you-decided')).toBeNull());
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(2));
  });

  // Panel of 1.6.2, L16: the time of the decision had no word.
  it('names the time Decided in the fold when the line holds no time', async () => {
    dropAfterClose();
    vi.mocked(closeWithNoVerdict).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { needsYouCleared: 'casey closed this item with no verdict.' };
    });
    const decided = /closed this item with no verdict\. Decided \d{4}-\d\d-\d\d \d\d:\d\d UTC/;
    await closeRow();
    await screen.findByTestId('needs-you-item-closed');
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    cleanup();
    mount();
    expect(await screen.findByTestId('needs-you-decided-receipt')).toHaveTextContent(decided);
  });

  it('NEGATIVE CONTROL: a put back that the server refuses ends the stored receipt', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const live = await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    await waitFor(() => expect(within(live).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    cleanup();
    mount();
    const fold = await screen.findByTestId('needs-you-decided');
    vi.mocked(putBackInNeedsYou).mockRejectedValue(new ApiError('This item is not closed.', 409));
    fireEvent.click(within(fold).getByRole('button', { name: onRow('Put back in Needs you') }));
    // The row states the refusal and offers no second undo.
    expect(await within(fold).findByRole('alert')).toHaveTextContent('This item is not closed.');
    expect(within(fold).queryByRole('button', { name: anyRow('Put back in Needs you') })).toBeNull();
    // The store holds the receipt no more: a second reload shows no fold.
    cleanup();
    mount();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(4));
    await screen.findAllByTestId('needs-you-item');
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
  });

  it('NEGATIVE CONTROL: a reload whose list holds the item again shows no fold and ends the receipt', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    cleanup();
    // Another hand put the item back: the server lists it again.
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [NMI_STEP, TP_STEP], total: 2 });
    mount();
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(2));
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    // The page ends the stored receipt in an effect of the list read. On a
    // loaded runner that effect runs after the list shows, so run it before
    // the page closes.
    flushEffects();
    // The end of the receipt takes a state change and then a write of the
    // store. On the 2 CPU runner one flush did not always reach the write, so
    // wait for the store itself (load proof 2026-12-07).
    await waitFor(() => expect(readReceipts()).toHaveLength(0));
    // The next list leaves the item out, and the ended receipt does not come back.
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TP_STEP], total: 1 });
    mount();
    await waitFor(() => expect(screen.getAllByTestId('needs-you-item')).toHaveLength(1));
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
  });

  // Review 2026-12-06, decide-f4: after Put back the row opened, but the
  // total and the group heading kept the 1 off until the next read landed.
  it('puts the 1 back in the counts at the moment the held row opens again', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    const note = await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    await waitFor(() => expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    // The read after the put back does not land.
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
    await waitFor(() => expect(within(screen.getAllByTestId('needs-you-item')[0]).queryByTestId('needs-you-item-closed')).toBeNull());
    // The row is open, and every count states it waits.
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.');
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent).join(' ')).not.toMatch(/decided/);
  });

  it('NEGATIVE CONTROL: a held row that stays closed keeps the 1 off the counts', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent).join(' ')).toMatch(/· 1 decided(?! on this page)/);
  });

  it('NEGATIVE CONTROL: after Put back the list read decides the row', async () => {
    dropAfterClose();
    await closeRow();
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const note = await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    // The server lists the item again after the put back.
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [NMI_STEP, TP_STEP], total: 2 });
    await waitFor(() => expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled());
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.'));
    const rows = screen.getAllByTestId('needs-you-item');
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).queryByTestId('needs-you-item-closed')).toBeNull();
    expect(within(rows[0]).getByRole('button', { name: /^Close with no verdict: / })).toBeInTheDocument();
  });
});

describe('Close with no verdict on a row of Needs you', () => {
  it('closes the item with a reason and stays on the queue', async () => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: 'x' });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const row = rows.find((r) => r.textContent?.includes('ET POLICY SSH session'))!;
    fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict: / }));
    const confirm = within(row).getByTestId('needs-you-item-close-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'An old test of the owner.' } });
    fireEvent.click(within(confirm).getByRole('button', { name: onRow('Close with no verdict') }));
    await waitFor(() => expect(closeWithNoVerdict).toHaveBeenCalledWith('run-nmi', 'An old test of the owner.'));
    // The press does not open the item.
    expect(screen.queryByText('investigation page')).toBeNull();
    expect(forbiddenWords(row)).toEqual([]);
  });

  // The design refresh of 2026-11-22 put the age, the event time and the link
  // of a row in a third column of its own width. The form of the close holds
  // a sentence and a field, so it sits in the column of the decision with
  // the title. The row opens the item on a press outside a control: the
  // field of the reason is no control of the row.
  it('keeps the form in the column of the decision, and a press in the Reason field opens no item', async () => {
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const row = rows.find((r) => r.textContent?.includes('ET POLICY SSH session'))!;
    fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict: / }));
    const confirm = within(row).getByTestId('needs-you-item-close-confirm');
    // Line 2 holds the decision (P-07), and an open form takes its whole width.
    const line = within(row).getByTestId('row-line-2');
    expect(line.contains(confirm)).toBe(true);
    expect(within(row).getByRole('group', { name: /^Actions for / }).className).toContain('has-[');
    expect(within(row).getByTestId('row-line-1').contains(confirm)).toBe(false);
    fireEvent.click(within(confirm).getByLabelText('Reason'));
    fireEvent.click(confirm);
    expect(screen.queryByText('investigation page')).toBeNull();
    expect(closeWithNoVerdict).not.toHaveBeenCalled();
  });

  it('offers no close on a true positive', async () => {
    // NEGATIVE CONTROL: a true positive has its own decisions.
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    const row = rows.find((r) => r.textContent?.includes('ET EXPLOIT Example Upload Request'))!;
    expect(within(row).queryByRole('button', { name: /^Close with no verdict\b/ })).toBeNull();
  });

  it('reads the field of the server and no verdict', async () => {
    // The route decides by the rule of the queue. A row that read the verdict
    // offered a close that the route refused.
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...NMI, canCloseNoVerdict: false }, { ...TP, verdict: 'inconclusive' }],
      total: 2,
    });
    mount();
    const rows = await screen.findAllByTestId('needs-you-item');
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(within(row).queryByRole('button', { name: /^Close with no verdict\b/ })).toBeNull();
    }
  });
});

// Dogfood 2026-12-25, NY-27: the step was a text link, and the close that ends
// the work with no verdict had the frame.
describe('the weight of the step and of the close on a row', () => {
  it('frames the step, and draws the close as a quiet button', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...NMI, action: { label: 'Decide on the verdict', writes: 'soc-ai stores the verdict.' } }],
      total: 1,
    });
    mount();
    const row = await screen.findByTestId('needs-you-item');
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveAttribute('data-variant', 'secondary');
    expect(step).toHaveAttribute('href', '/investigation/run-nmi');
    expect(step).toHaveAccessibleName(onRow('Decide on the verdict'));
    expect(within(row).getByTestId('needs-you-item-close')).toHaveAttribute('data-variant', 'quiet');
  });
});

// Dogfood 2026-12-25, NY-05: a colleague closed the item, and the row kept its
// open form and its wait.
describe('a row that a colleague closed first', () => {
  const COLLEAGUE = 'robin closed this item with no verdict at 2026-12-25 22:03 UTC. Reason: An old test.';

  it('shows the receipt of the colleague with the put back, and stores no receipt', async () => {
    vi.mocked(closeWithNoVerdict).mockRejectedValue(new ApiError('This item is closed already.', 409, 'already_cleared'));
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-nmi', needsYouCleared: COLLEAGUE, canPutBack: true } as unknown as Investigation);
    vi.mocked(putBackInNeedsYou).mockResolvedValue({ needsYouCleared: null });
    vi.mocked(getNeedsYouItems).mockResolvedValueOnce({ items: [NMI, TP], total: 2 }).mockResolvedValue({ items: [TP], total: 1 });
    sessionStorage.clear();
    const row = await closeRow();
    const note = await within(row).findByTestId('needs-you-item-closed');
    expect(note).toHaveTextContent(COLLEAGUE);
    expect(within(row).queryByRole('alert')).toBeNull();
    expect(within(row).queryByTestId('needs-you-item-age')).toBeNull();
    // The counts read again, and the row stays at its place.
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(screen.getAllByTestId('needs-you-item')).toHaveLength(2);
    // The heading names no page: robin decided on another one (NY-05).
    expect(screen.getAllByTestId('needs-you-group-heading').map((h) => h.textContent)).toContain('No severity · 1 waits · 1 decided');
    // This person did not decide: the fold of this session holds no receipt.
    flushEffects();
    expect(readReceipts()).toEqual([]);
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(putBackInNeedsYou).toHaveBeenCalledWith('run-nmi'));
  });
});
