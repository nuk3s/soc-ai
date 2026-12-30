// "Mark as handled" on a row of Needs you (owner decision 2026-11-23). A true
// positive with no action that soc-ai can execute named "Override verdict" as
// its step, and an override of a correct verdict stored a false record. The
// row now offers the mark by the server field `canMarkHandled`. One press
// writes, with no confirm. The row keeps the line of the server and "Put back
// in Needs you" until the analyst leaves the page.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HANDLED_WRITES } from '../lib/needsYouButtons';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return {
    ...actual,
    getNeedsYouItems: vi.fn(),
    getNeedsYouCount: vi.fn(),
    markHandled: vi.fn(),
    undoHandled: vi.fn(),
    putBackInNeedsYou: vi.fn(),
    getInvestigation: vi.fn(),
  };
});
import {
  ApiError,
  emitNeedsYouChanged,
  getInvestigation,
  getNeedsYouCount,
  getNeedsYouItems,
  markHandled,
  putBackInNeedsYou,
  undoHandled,
  type NeedsYouItem,
} from '../lib/api';
import { DEMO_ACTION_NOTE, DemoProvider } from '../lib/demo';
import { readReceipts } from '../lib/sessionReceipts';
import { ToastProvider } from '../lib/toast';
import { forbiddenWords } from '../test/analystWords';
import { flushEffects } from '../test/flushEffects';
import { anyRow, onRow } from '../test/rowNames';

const WRITES =
  'soc-ai stores your name and the time. The verdict stays true positive. Nothing goes to Security Onion.';

const TEXT_TP: NeedsYouItem = {
  type: 'investigation',
  id: 'run-text',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'soc-ai recommends no action that the console can execute.',
  why: 'soc-ai recommends no action that the console can execute. This true positive waits for a decision.',
  since: '2026-11-20T09:00:00Z',
  eventAt: '2026-11-20T09:00:00Z',
  href: '/investigation/run-text',
  stage: null,
  verdict: 'true_positive',
  action: { label: 'Mark as handled', writes: WRITES },
  canMarkHandled: true,
};

const ESCALATE_TP: NeedsYouItem = {
  ...TEXT_TP,
  id: 'run-esc',
  title: 'ET EXPLOIT Example Chunked Request',
  href: '/investigation/run-esc',
  action: { label: 'Escalate to case', writes: 'Opens a case in Security Onion.' },
  canMarkHandled: false,
};

const LINE =
  'casey marked this investigation as handled at 2026-11-23 14:02 UTC. The verdict stays true positive. soc-ai wrote nothing to Security Onion.';

function mount({ demo = false }: { demo?: boolean } = {}) {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <DemoProvider demo={demo}>
        <ToastProvider>
          <Routes>
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/investigation/:id" element={<p>investigation page</p>} />
          </Routes>
        </ToastProvider>
      </DemoProvider>
    </MemoryRouter>,
  );
}

const rowOf = async (title: string) => {
  const rows = await screen.findAllByTestId('needs-you-item');
  return rows.find((r) => r.querySelector('[data-testid=needs-you-item-title]')?.textContent === title)!;
};

const toasts = () => screen.queryByRole('region', { name: 'Notifications' });

/** The list before the mark, then the list with no item of the mark. */
function dropAfterMark() {
  vi.mocked(getNeedsYouItems)
    .mockResolvedValueOnce({ items: [TEXT_TP, ESCALATE_TP], total: 2 })
    .mockResolvedValue({ items: [ESCALATE_TP], total: 1 });
  // Each write moves the needs-you count, as the API module says.
  vi.mocked(markHandled).mockImplementation(async () => {
    emitNeedsYouChanged();
    return { needsYouHandled: LINE, canUndoHandled: true };
  });
  vi.mocked(undoHandled).mockImplementation(async () => {
    emitNeedsYouChanged();
    return { needsYouHandled: null, canUndoHandled: false };
  });
}

beforeEach(() => {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TEXT_TP, ESCALATE_TP], total: 2 });
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});

afterEach(() => {
  // Unmount first. Under load the list read of the last write starts in a
  // later task, and that read must not meet a mock with no answer.
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(markHandled).mockReset();
  vi.mocked(undoHandled).mockReset();
  vi.mocked(putBackInNeedsYou).mockReset();
  vi.mocked(getInvestigation).mockReset();
});

describe('Mark as handled on a row of Needs you', () => {
  it('names the step as the button, and describes the write', async () => {
    mount();
    const row = await rowOf(TEXT_TP.title);
    const step = within(row).getByTestId('needs-you-item-action');
    expect(within(step).getByRole('button', { name: /^Mark as handled: / })).toBeEnabled();
    // The write is text for a screen reader (P-06).
    expect(within(step).getByRole('button', { name: /^Mark as handled: /, description: HANDLED_WRITES })).toBeEnabled();
    expect(within(step).getByText(HANDLED_WRITES)).toHaveClass('sr-only');
    // The label is the button: the step is not printed twice.
    expect(step.textContent?.match(/Mark as handled/g)).toHaveLength(1);
    expect(forbiddenWords(row)).toEqual([]);
  });

  it('states the reason once in one dim sentence, with no sentence of the wait (decide-y1)', async () => {
    mount();
    const row = await rowOf(TEXT_TP.title);
    const why = within(row).getByTestId('needs-you-item-reason');
    expect(why).toHaveTextContent(/^Why: soc-ai recommends no action that the console can execute\.$/);
    expect(row).not.toHaveTextContent('waits for a decision');
    expect(row).not.toHaveTextContent('The verdict stays true positive');
    expect(row.textContent?.match(/true positive/gi) ?? []).toHaveLength(1);
  });

  it('keeps the label of Mark as handled and shows the spinner while the write waits (decide-y4)', async () => {
    let finish: (v: { needsYouHandled: string; canUndoHandled: boolean }) => void = () => {};
    vi.mocked(markHandled).mockImplementation(() => new Promise((res) => (finish = res)));
    mount();
    const row = await rowOf(TEXT_TP.title);
    const button = within(row).getByRole('button', { name: /^Mark as handled: / });
    // NEGATIVE CONTROL: at rest the button is not busy.
    expect(button).not.toHaveAttribute('aria-busy');
    fireEvent.click(button);
    await waitFor(() => expect(within(row).getByRole('button', { name: /^Mark as handled: / })).toHaveAttribute('aria-busy', 'true'));
    expect(within(row).getByRole('button', { name: /^Mark as handled: / })).toBeDisabled();
    expect(row).not.toHaveTextContent('Marking');
    await act(async () => finish({ needsYouHandled: LINE, canUndoHandled: true }));
    expect(await within(row).findByTestId('needs-you-item-closed')).toHaveTextContent(LINE);
  });

  it('NEGATIVE CONTROL: a row with no mark keeps the sentence of the server', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...TEXT_TP, canMarkHandled: false }], total: 1 });
    mount();
    const row = await rowOf(TEXT_TP.title);
    expect(within(row).getByTestId('needs-you-item-reason')).toHaveTextContent('This true positive waits for a decision.');
  });

  it('writes on one press with no confirm, and the press opens no item', async () => {
    dropAfterMark();
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    await waitFor(() => expect(markHandled).toHaveBeenCalledWith('run-text'));
    expect(markHandled).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('investigation page')).toBeNull();
  });

  it('keeps the row with the line and Put back after each list read, and the counts drop at once', async () => {
    dropAfterMark();
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    // The total changes at once. The part heading names the part with no
    // count: the header states it (finding system-4).
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(screen.getAllByTestId('needs-you-part-heading').map((h) => h.textContent)).toEqual(['Threat decisions']);
    let rows = screen.getAllByTestId('needs-you-item');
    expect(rows).toHaveLength(2);
    const note = within(rows[0]).getByTestId('needs-you-item-closed');
    expect(note).toHaveTextContent(LINE);
    expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled();
    // NEGATIVE CONTROL: the row offers no second mark and states no step.
    expect(within(rows[0]).queryByRole('button', { name: /^Mark as handled\b/ })).toBeNull();
    expect(within(rows[0]).queryByTestId('needs-you-item-action')).toBeNull();
    // The receipt of the row is the one closure: no toast (finding queue-3).
    // The decided row states no wait (finding queue-1). The verdict stays in a
    // calm tone (NY-18, D-26).
    expect(toasts()).toBeNull();
    expect(rows[0]).toHaveAttribute('data-decided', 'true');
    expect(within(rows[0]).queryByTestId('needs-you-item-marks')).toBeNull();
    expect(within(rows[0]).getByTestId('needs-you-item-decided-verdict')).toHaveTextContent(/^True positive$/);
    expect(within(rows[0]).queryByTestId('needs-you-item-age')).toBeNull();
    expect(within(rows[0]).queryByTestId('needs-you-item-detail')).toBeNull();
    // A later read keeps the row too.
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(3));
    rows = screen.getAllByTestId('needs-you-item');
    expect(rows).toHaveLength(2);
    expect(within(rows[0]).getByTestId('needs-you-item-closed')).toHaveTextContent(LINE);
    // The total counts the items that wait, and the marked item waits no more.
    expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.');
    expect(getInvestigation).not.toHaveBeenCalled();
  });

  it('puts the item back from the row, and the list read decides the row', async () => {
    dropAfterMark();
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    await waitFor(() => expect(getNeedsYouItems).toHaveBeenCalledTimes(2));
    const note = await within(screen.getAllByTestId('needs-you-item')[0]).findByTestId('needs-you-item-closed');
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [TEXT_TP, ESCALATE_TP], total: 2 });
    fireEvent.click(within(note).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(undoHandled).toHaveBeenCalledWith('run-text'));
    expect(putBackInNeedsYou).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('2 decisions wait on you.'));
    const rows = screen.getAllByTestId('needs-you-item');
    expect(within(rows[0]).queryByTestId('needs-you-item-closed')).toBeNull();
    expect(within(rows[0]).getByRole('button', { name: /^Mark as handled: / })).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: offers no put back when the answer says the item does not wait again', async () => {
    vi.mocked(markHandled).mockResolvedValue({ needsYouHandled: LINE, canUndoHandled: false });
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    const note = await within(row).findByTestId('needs-you-item-closed');
    expect(within(note).queryByRole('button', { name: anyRow('Put back in Needs you') })).toBeNull();
    expect(note).toHaveTextContent(LINE);
    expect(toasts()).toBeNull();
    // The headline stays the link to the investigation.
    fireEvent.click(within(row).getAllByRole('link')[0]);
    expect(await screen.findByText('investigation page')).toBeInTheDocument();
  });

  // Dogfood 2026-12-25, NY-05: the same refusal as on a close.
  it('shows the receipt of a colleague who marked the item first, and stores none', async () => {
    const other = LINE.replace('casey', 'robin');
    vi.mocked(markHandled).mockRejectedValue(new ApiError('Marked already.', 409, 'already_handled'));
    vi.mocked(getInvestigation).mockResolvedValue({ id: 'run-text', needsYouHandled: other, canUndoHandled: true } as never);
    sessionStorage.clear();
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    const note = await within(row).findByTestId('needs-you-item-closed');
    expect(note).toHaveTextContent(other);
    expect(within(note).getByRole('button', { name: onRow('Put back in Needs you') })).toBeEnabled();
    expect(within(row).queryByRole('alert')).toBeNull();
    flushEffects();
    expect(readReceipts()).toEqual([]);
  });

  it('states the refusal when the read of the item fails', async () => {
    vi.mocked(markHandled).mockRejectedValue(new ApiError('Marked already.', 409, 'already_handled'));
    vi.mocked(getInvestigation).mockRejectedValue(new Error('no answer'));
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    expect(await within(row).findByRole('alert')).toHaveTextContent('Marked already.');
    expect(within(row).queryByTestId('needs-you-item-closed')).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed mark keeps the step and states the error', async () => {
    vi.mocked(markHandled).mockRejectedValue(new Error('soc-ai could not store the change, so it changed nothing. Try again.'));
    mount();
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    expect(await within(row).findByRole('alert')).toHaveTextContent('soc-ai could not store the change');
    expect(within(row).queryByTestId('needs-you-item-closed')).toBeNull();
    expect(within(row).getByRole('button', { name: /^Mark as handled: / })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: the demo sends no request and states the demo note', async () => {
    mount({ demo: true });
    const row = await rowOf(TEXT_TP.title);
    fireEvent.click(within(row).getByRole('button', { name: /^Mark as handled: / }));
    expect(await within(row).findByTestId('demo-refusal')).toHaveTextContent(DEMO_ACTION_NOTE);
    expect(markHandled).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a row with no server field offers no mark', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...TEXT_TP, canMarkHandled: false }, ESCALATE_TP],
      total: 2,
    });
    mount();
    const row = await rowOf(TEXT_TP.title);
    expect(within(row).queryByRole('button', { name: /^Mark as handled\b/ })).toBeNull();
    // The step is the link to the place of the step, as on an older server:
    // the row names no button that it does not hold (finding queue-4).
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveTextContent('Mark as handled');
    expect(step).toHaveAttribute('title', WRITES);
    expect(step).toHaveAttribute('href', TEXT_TP.href);
    const other = await rowOf(ESCALATE_TP.title);
    expect(within(other).queryByRole('button', { name: /^Mark as handled\b/ })).toBeNull();
  });
});

// Range walk 2026-11-23, F1. The row of a promoted lead whose one action, the
// escalate, the promotion blocks named "Dismiss the recommended action". The
// server now names Mark as handled for it, and the row offers the button.
const LEAD_TP: NeedsYouItem = {
  ...TEXT_TP,
  id: 'run-lead',
  title: 'Lead 10 on 10.20.30.5',
  href: '/investigation/run-lead',
  actions: [],
};

const DISMISS = {
  label: 'Dismiss the recommended action',
  writes: 'Dismiss closes the action in soc-ai. Nothing goes to Security Onion.',
};

describe('Mark as handled on the row of a promoted lead with a blocked escalate', () => {
  it('names the step as the button and writes on one press', async () => {
    vi.mocked(getNeedsYouItems)
      .mockResolvedValueOnce({ items: [LEAD_TP, ESCALATE_TP], total: 2 })
      .mockResolvedValue({ items: [ESCALATE_TP], total: 1 });
    vi.mocked(markHandled).mockImplementation(async () => {
      emitNeedsYouChanged();
      return { needsYouHandled: LINE, canUndoHandled: true };
    });
    mount();
    const row = await rowOf(LEAD_TP.title);
    const step = within(row).getByTestId('needs-you-item-action');
    // The write is text for a screen reader (P-06).
    expect(within(step).getByRole('button', { name: /^Mark as handled: /, description: HANDLED_WRITES })).toBeEnabled();
    expect(within(step).getByText(HANDLED_WRITES)).toHaveClass('sr-only');
    expect(step).not.toHaveTextContent('Dismiss');
    fireEvent.click(within(step).getByRole('button', { name: /^Mark as handled: / }));
    await waitFor(() => expect(markHandled).toHaveBeenCalledWith('run-lead'));
    await waitFor(() => expect(screen.getByTestId('needs-you-total')).toHaveTextContent('1 decision waits on you.'));
    expect(within(screen.getAllByTestId('needs-you-item')[0]).getByTestId('needs-you-item-closed')).toHaveTextContent(LINE);
    expect(forbiddenWords(row)).toEqual([]);
  });

  it('NEGATIVE CONTROL: a blocked write that can open keeps the Dismiss step as a link', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({
      items: [{ ...LEAD_TP, action: DISMISS, canMarkHandled: false }],
      total: 1,
    });
    mount();
    const row = await rowOf(LEAD_TP.title);
    expect(within(row).queryByRole('button', { name: /^Mark as handled\b/ })).toBeNull();
    const step = within(row).getByTestId('needs-you-item-action');
    expect(step).toHaveTextContent(DISMISS.label);
    expect(step).toHaveAttribute('title', DISMISS.writes);
  });
});
