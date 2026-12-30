// The bulk bar states the counts of the server and presses with no dialog.
// The bulk client is a fake: each test sets the preview and the press.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../lib/api';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { ToastProvider, ToastReserve } from '../lib/toast';
import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import { BulkBar, PREVIEW_DEBOUNCE_MS } from './BulkBar';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../lib/bulkApi', () => api);

function plan(verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

function preview(plans: BulkPlan[], extra: Partial<BulkPreview> = {}): BulkPreview {
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count: 21,
    total: 21,
    cap: 2000,
    by_type: { investigation: 21 },
    digest: 'd',
    sample: [],
    plans,
    ...extra,
  };
}

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 21,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 21,
    total: 21,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

const TARGETS = [{ type: 'investigation' as const, id: 'inv-1' }];

function renderBar(props: Partial<Parameters<typeof BulkBar>[0]> = {}) {
  const onDone = vi.fn();
  render(
    <ToastProvider>
      <BulkBar
        scope="investigations"
        targets={TARGETS}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
        onDone={onDone}
        {...props}
      />
    </ToastProvider>,
  );
  return { onDone };
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('BulkBar', () => {
  it('renders nothing with no selection', () => {
    renderBar({ targets: [] });
    expect(screen.queryByTestId('bulk-bar')).toBeNull();
    expect(api.previewBulk).not.toHaveBeenCalled();
  });

  it('labels each verb with the count of the server plan', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 21), plan('dismiss', 0)]));
    renderBar();
    await waitFor(() => expect(screen.getByTestId('bulk-archive')).toHaveTextContent('Archive 21 investigations'));
    expect(api.previewBulk).toHaveBeenCalledWith({ scope: 'investigations', ids: TARGETS });
    // A verb that the plan does not offer is disabled with its reason.
    expect(screen.getByTestId('bulk-acknowledge')).toBeDisabled();
    expect(screen.getByTestId('bulk-acknowledge')).toHaveAttribute(
      'title',
      'This verb does not apply to the selection.',
    );
    expect(screen.getByTestId('bulk-dismiss')).toBeDisabled();
    expect(screen.getByTestId('bulk-dismiss')).toHaveAttribute(
      'title',
      'No selected item has a request of soc-ai to dismiss.',
    );
    expect(screen.getByTestId('bulk-line')).toHaveTextContent(
      'Takes 21 items out of the lists. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    );
  });

  it('states the cap and the total of a filter over the cap', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('archive', 2000)], { count: 2000, total: 3410, by_type: { investigation: 2000 } }),
    );
    renderBar({ targets: [], allMatching: { types: ['investigation'] }, matchingTotal: 3410 });
    await waitFor(() =>
      expect(screen.getByTestId('bulk-archive')).toHaveTextContent('Archive 2,000 of 3,410 investigations'),
    );
    expect(api.previewBulk).toHaveBeenCalledWith({
      scope: 'investigations',
      filter: { types: ['investigation'] },
    });
  });

  it('takes the total of the label from the preview, not from the page', async () => {
    // The page loaded 106 rules. A colleague decided 3 before the preview, so
    // the server froze 103 of 103. The label states no cap.
    api.previewBulk.mockResolvedValue(
      preview([plan('archive', 103)], { count: 103, total: 103, by_type: { rule: 103 } }),
    );
    renderBar({
      scope: 'needs_you',
      targets: [],
      allMatching: { types: ['rule'] },
      matchingTotal: 106,
      verbs: ['archive'],
    });
    await waitFor(() => expect(screen.getByTestId('bulk-archive')).toHaveTextContent('Archive 103 rules'));
    expect(screen.getByTestId('bulk-archive')).not.toHaveTextContent('of 106');
  });

  it('changes the acknowledge label and the expected count with an option', async () => {
    api.previewBulk.mockResolvedValue(
      preview(
        [
          plan('acknowledge', 5, {
            alerts: 1121,
            options: { include_weak: { adds_items: 2, adds_alerts: 214 } },
          }),
        ],
        { by_type: { rule: 5 }, count: 5, total: 5 },
      ),
    );
    api.executeBulk.mockResolvedValue(press({ state: 'running', verb: 'acknowledge' }));
    api.getBulkPress.mockResolvedValue(press({ state: 'running', verb: 'acknowledge' }));
    renderBar({ scope: 'needs_you', targets: [{ type: 'rule', id: 'r1' }], verbs: ['acknowledge'] });
    await screen.findByText('Acknowledge 5 rules · 1,121 alerts');
    const button = screen.getByTestId('bulk-acknowledge');
    fireEvent.click(screen.getByTestId('bulk-option-include_weak'));
    expect(button).toHaveTextContent('Acknowledge 7 rules · 1,335 alerts');
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalled());
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({
      token: 'tok-1',
      verb: 'acknowledge',
      expected: 7,
      options: { include_weak: true },
    });
    // A press that works in the background shows its progress and Stop.
    await screen.findByTestId('bulk-stop');
  });

  it('presses with no dialog and offers Undo in a toast', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 21)]));
    api.executeBulk.mockResolvedValue(press());
    api.undoBulkPress.mockResolvedValue(press({ press_id: 8, undo_of: 7, verb: 'restore', can_undo: false }));
    const { onDone } = renderBar({ verbs: ['archive'] });
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    expect(api.executeBulk.mock.calls[0][0]).toEqual({
      token: 'tok-1',
      verb: 'archive',
      expected: 21,
      reason: 'old_no_action',
      note: '',
      options: {},
    });
    expect(await screen.findByText('Archived 21 items.')).toBeInTheDocument();
    expect(onDone).toHaveBeenCalledWith(expect.objectContaining({ press_id: 7 }), TARGETS);
    fireEvent.click(screen.getByText('Undo'));
    await waitFor(() => expect(api.undoBulkPress).toHaveBeenCalledWith(7));
    expect(await screen.findByText('Restored 21 items.')).toBeInTheDocument();
  });

  // Panel 1.6.2, O12: the result of a bulk press stayed until a person closed
  // it, on each page, and took a strip off the page.
  describe('the time of the result', () => {
    const go = async () => {
      vi.useFakeTimers();
      api.previewBulk.mockResolvedValue(preview([plan('archive', 21)]));
      render(
        <ToastProvider>
          <BulkBar scope="investigations" targets={TARGETS} allMatching={null} matchingTotal={0} verbs={['archive']} />
          <ToastReserve />
        </ToastProvider>,
      );
      await act(() => vi.advanceTimersByTimeAsync(PREVIEW_DEBOUNCE_MS + 10));
      fireEvent.click(screen.getByText('Archive 21 investigations'));
      await act(() => vi.advanceTimersByTimeAsync(0));
    };

    it('closes after 10 s and takes no strip off the page', async () => {
      api.executeBulk.mockResolvedValue(press());
      await go();
      expect(screen.getByText('Archived 21 items.')).toBeInTheDocument();
      expect(screen.getByTestId('toast-reserve')).not.toHaveAttribute('data-reserved');
      act(() => vi.advanceTimersByTime(9_000));
      expect(screen.getByText('Undo')).toBeInTheDocument();
      act(() => vi.advanceTimersByTime(1_000));
      expect(screen.queryByText('Archived 21 items.')).toBeNull();
    });

    it.each([
      ['a press that stopped', { state: 'partial' as const, done: 20, held_back: 1 }],
      ['a press that left a record', { done: 20, skipped: [{ type: 'investigation' as const, id: 'inv-1', reason: 'changed' }] }],
    ])('NEGATIVE CONTROL: %s stays', async (_name, extra) => {
      api.executeBulk.mockResolvedValue(press(extra));
      await go();
      act(() => vi.advanceTimersByTime(60_000));
      expect(screen.getByRole('status')).toHaveTextContent('Archived 20 items.');
    });
  });

  it('reads an undo that works in the background to its end', async () => {
    // An undo of more than 500 records answers 202 with a running press.
    api.previewBulk.mockResolvedValue(preview([plan('archive', 1207)], { count: 1207, total: 1207 }));
    api.executeBulk.mockResolvedValue(press({ done: 1207, count: 1207, total: 1207 }));
    const undo = { press_id: 8, undo_of: 7, verb: 'restore' as const, can_undo: false, count: 1207, total: 1207 };
    api.undoBulkPress.mockResolvedValue(press({ ...undo, state: 'running', done: 0, remaining: 1207 }));
    api.getBulkPress.mockResolvedValue(press({ ...undo, state: 'done', done: 1207 }));
    const onDone = vi.fn();
    const bar = (targets: typeof TARGETS) => (
      <ToastProvider>
        <BulkBar
          scope="investigations"
          targets={targets}
          allMatching={null}
          matchingTotal={0}
          verbs={['archive']}
          onDone={onDone}
        />
      </ToastProvider>
    );
    const { rerender } = render(bar(TARGETS));
    fireEvent.click(await screen.findByText('Archive 1,207 investigations'));
    expect(await screen.findByText('Archived 1,207 items.')).toBeInTheDocument();
    // The page read its list again and cleared the selection.
    rerender(bar([]));
    fireEvent.click(screen.getByText('Undo'));
    await waitFor(() => expect(api.undoBulkPress).toHaveBeenCalledWith(7));
    // The bar shows the progress and Stop. The running answer is no result.
    expect(await screen.findByTestId('bulk-stop')).toBeInTheDocument();
    expect(screen.getByTestId('bulk-line')).toHaveTextContent('Restored 0 of 1,207 items.');
    expect(onDone).toHaveBeenCalledTimes(1);
    // The poll reads the undo to its end, then the bar states the result.
    expect(await screen.findByText('Restored 1,207 items.', {}, { timeout: 4000 })).toBeInTheDocument();
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(2));
    expect(onDone.mock.calls[1][0]).toMatchObject({ press_id: 8, state: 'done', done: 1207 });
    expect(api.getBulkPress).toHaveBeenCalledWith(8);
    expect(screen.queryByTestId('bulk-stop')).toBeNull();
  }, 10_000);

  it('sends the reason that the operator picks, and the note of Other', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 21)]));
    api.executeBulk.mockResolvedValue(press());
    renderBar({ verbs: ['archive'] });
    await screen.findByText('Archive 21 investigations');
    fireEvent.change(screen.getByTestId('bulk-archive-reason'), { target: { value: 'other' } });
    fireEvent.change(screen.getByTestId('bulk-note'), { target: { value: 'lab noise' } });
    fireEvent.click(screen.getByText('Archive 21 investigations'));
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalled());
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({ reason: 'other', note: 'lab noise' });
  });

  it('keeps Dismiss off until a reason is picked for leads', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('dismiss', 3)], { by_type: { lead: 3 }, count: 3, total: 3 }));
    renderBar({ scope: 'leads', targets: [{ type: 'lead', id: '4' }], verbs: ['dismiss'] });
    await screen.findByText('Dismiss 3 leads');
    const button = screen.getByTestId('bulk-dismiss');
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', 'Pick a reason to dismiss.');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'duplicate' } });
    expect(button).not.toBeDisabled();
  });

  // Panel 1.6.2, M1: "Dismiss 19 investigations" wrote on one press with no
  // reason. All 19 needed more info, and the row asks for a reason there.
  it('keeps Dismiss off until a reason is picked for investigations that need more info', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('dismiss', 19, { by_type: { investigation: 19 } })], { count: 19, total: 19 }),
    );
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss', done: 19, count: 19 }));
    renderBar({ verbs: ['dismiss'] });
    await screen.findByText('Dismiss 19 investigations');
    const button = screen.getByTestId('bulk-dismiss');
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', 'Pick a reason to dismiss.');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'benign' } });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({ verb: 'dismiss', expected: 19, reason: 'benign' });
  });

  it('keeps Dismiss off for investigations while the reason is Other with no words', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('dismiss', 21)]));
    renderBar({ verbs: ['dismiss'] });
    await screen.findByText('Dismiss 21 investigations');
    const button = screen.getByTestId('bulk-dismiss');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'other' } });
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', 'Write the reason.');
    fireEvent.change(screen.getByTestId('bulk-note'), { target: { value: '  ' } });
    expect(button).toBeDisabled();
    fireEvent.change(screen.getByTestId('bulk-note'), { target: { value: 'Lab noise' } });
    expect(button).toBeEnabled();
  });

  it('NEGATIVE CONTROL: a Dismiss of rules takes one press and no reason', async () => {
    // The selection holds an investigation that the Dismiss leaves.
    api.previewBulk.mockResolvedValue(
      preview([plan('dismiss', 3, { by_type: { rule: 3 } })], {
        count: 4,
        total: 4,
        by_type: { rule: 3, investigation: 1 },
      }),
    );
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss', done: 3, count: 3 }));
    renderBar({ scope: 'needs_you', verbs: ['dismiss'] });
    await screen.findByText('Dismiss 3 items');
    expect(screen.queryByTestId('bulk-dismiss-reason')).toBeNull();
    fireEvent.click(screen.getByTestId('bulk-dismiss'));
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({ verb: 'dismiss', reason: '' });
  });

  it('shows the buttons disabled on the demo', async () => {
    api.previewBulk.mockRejectedValue(new ApiError('The demo is read-only.', 403, 'demo_mode'));
    renderBar();
    await waitFor(() =>
      expect(screen.getByTestId('bulk-line')).toHaveTextContent('The demo changes no record.'),
    );
    for (const verb of ['acknowledge', 'dismiss', 'archive']) {
      expect(screen.getByTestId(`bulk-${verb}`)).toBeDisabled();
    }
  });

  it('reads the plan again after a count that changed', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('archive', 21)]));
    api.executeBulk.mockRejectedValue(
      new ApiError('The press expected 21 records, and the plan holds 20.', 409, 'count_changed'),
    );
    renderBar({ verbs: ['archive'] });
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('bulk-line')).toHaveTextContent('The press expected 21 records');
  });

  it('asks once for a burst of changes', async () => {
    vi.useFakeTimers();
    api.previewBulk.mockResolvedValue(preview([plan('archive', 1)]));
    const { rerender } = render(
      <BulkBar scope="investigations" targets={TARGETS} allMatching={null} matchingTotal={0} verbs={['archive']} />,
    );
    for (const id of ['inv-2', 'inv-3']) {
      rerender(
        <BulkBar
          scope="investigations"
          targets={[...TARGETS, { type: 'investigation', id }]}
          allMatching={null}
          matchingTotal={0}
          verbs={['archive']}
        />,
      );
    }
    await act(async () => {
      await vi.advanceTimersByTimeAsync(300);
    });
    expect(api.previewBulk).toHaveBeenCalledTimes(1);
  });
});

// The demo with private copies: a preview makes the copy of a visitor, so a bar
// that is on the page at its load asks after a press only.
describe('the bar of a page load in the demo with private copies', () => {
  beforeEach(() => api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 1)])));
  afterEach(() => setDemoCopy(NO_COPY));
  const banner = () =>
    render(
      <ToastProvider>
        <BulkBar scope="needs_you" targets={[]} allMatching={{ types: ['rule'] }} matchingTotal={1} verbs={['acknowledge']} />
      </ToastProvider>,
    );

  it('sends no preview before the press on Count the alerts', async () => {
    setDemoCopy({ mode: 'open', copy: 'none', endsAt: null });
    banner();
    await new Promise((done) => setTimeout(done, PREVIEW_DEBOUNCE_MS + 100));
    expect(api.previewBulk).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId('bulk-count'));
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('bulk-count')).toBeNull();
  });

  it('NEGATIVE CONTROL: sends it at once in a real deployment', async () => {
    banner();
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId('bulk-count')).toBeNull();
  });
});
