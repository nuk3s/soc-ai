// The bulk bar after the integrated review (2026-12-15).
//
// * One failed read of a running press ended the poll. The bar then showed
//   the progress line and Stop with no end, and never stated the result.
// * The dismiss reason of an earlier selection stayed in force for a
//   selection of another type. Dismiss was on beside "Pick a reason", and the
//   press sent a reason that the new type does not know.
// * A stopped or partial press took the tone of a success.
// * An undo that failed, or that restored a part, offered no second Undo.
//
// The bulk client is a fake: each test sets the preview and the press.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { ToastProvider } from '../lib/toast';
import { BulkBar, POLL_FAILED_LINE, POLL_FAILS_SHOWN, POLL_MS } from './BulkBar';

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
    count: 5,
    total: 5,
    cap: 2000,
    by_type: { rule: 5 },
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
    verb: 'acknowledge',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: '',
    note: '',
    done: 5,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 5,
    total: 5,
    alerts: 1121,
    alerts_planned: 1121,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

type Target = { type: 'rule' | 'lead' | 'campaign' | 'investigation'; id: string };

function Bar({ targets, verbs, onDone }: { targets: Target[]; verbs: BulkPlan['verb'][]; onDone?: () => void }) {
  return (
    <ToastProvider>
      <BulkBar scope="needs_you" targets={targets} allMatching={null} matchingTotal={0} verbs={verbs} onDone={onDone} />
    </ToastProvider>
  );
}

const wait = (ms: number) =>
  act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
  });

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

describe('BulkBar: the poll of a running press', () => {
  it('reads again after a failed read, and states the result at the end', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 5, { alerts: 1121 })]));
    api.executeBulk.mockResolvedValue(press({ state: 'running', done: 0, alerts: 0 }));
    api.getBulkPress
      .mockRejectedValueOnce(new Error('The request timed out.'))
      .mockResolvedValue(press({ state: 'done' }));
    const onDone = vi.fn();
    render(<Bar targets={[{ type: 'rule', id: 'r1' }]} verbs={['acknowledge']} onDone={onDone} />);
    fireEvent.click(await screen.findByText('Acknowledge 5 rules · 1,121 alerts'));
    await screen.findByTestId('bulk-stop');
    // The first read fails. The bar reads again and gets the end of the press.
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1), { timeout: POLL_MS * 4 });
    expect(api.getBulkPress).toHaveBeenCalledTimes(2);
    expect(await screen.findByText('Acknowledged 1,121 alerts.')).toBeInTheDocument();
    expect(screen.queryByTestId('bulk-stop')).toBeNull();
  }, 10_000);

  it('states the failed reads in the line, and keeps the poll', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 5, { alerts: 1121 })]));
    api.executeBulk.mockResolvedValue(press({ state: 'running', done: 0, alerts: 0 }));
    api.getBulkPress.mockRejectedValue(new Error('The request timed out.'));
    render(<Bar targets={[{ type: 'rule', id: 'r1' }]} verbs={['acknowledge']} />);
    fireEvent.click(await screen.findByText('Acknowledge 5 rules · 1,121 alerts'));
    await screen.findByTestId('bulk-stop');
    await waitFor(() => expect(api.getBulkPress).toHaveBeenCalledTimes(POLL_FAILS_SHOWN), {
      timeout: POLL_MS * (POLL_FAILS_SHOWN + 2),
    });
    await waitFor(() => expect(screen.getByTestId('bulk-line')).toHaveTextContent(POLL_FAILED_LINE));
    // The progress stays in the line beside the sentence.
    expect(screen.getByTestId('bulk-line')).toHaveTextContent('Acknowledged 0 of 1,121 alerts.');
    await wait(POLL_MS + 200);
    expect(api.getBulkPress.mock.calls.length).toBeGreaterThan(POLL_FAILS_SHOWN);
  }, 15_000);
});

describe('BulkBar: the dismiss reason of an earlier selection', () => {
  const LEAD_REASONS = [{ value: 'known_change', label: 'A known change' }];
  const CAMPAIGN_REASONS = [{ value: 'handled_outside', label: 'Handled outside soc-ai' }];
  const leadPlan = preview([plan('dismiss', 2, { options: { reasons: LEAD_REASONS, lead_reasons: LEAD_REASONS } })], {
    by_type: { lead: 2 },
    count: 2,
    total: 2,
  });
  const campaignPlan = preview(
    [plan('dismiss', 1, { options: { reasons: CAMPAIGN_REASONS, campaign_reasons: CAMPAIGN_REASONS } })],
    { by_type: { campaign: 1 }, count: 1, total: 1 },
  );

  it('asks again for a reason that the new type offers', async () => {
    api.previewBulk.mockResolvedValueOnce(leadPlan).mockResolvedValueOnce(campaignPlan);
    const leads: Target[] = [
      { type: 'lead', id: '1' },
      { type: 'lead', id: '2' },
    ];
    const view = render(<Bar targets={leads} verbs={['dismiss']} />);
    await screen.findByText('Dismiss 2 leads');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'known_change' } });
    expect(screen.getByTestId('bulk-dismiss')).not.toBeDisabled();
    view.rerender(<Bar targets={[]} verbs={['dismiss']} />);
    view.rerender(<Bar targets={[{ type: 'campaign', id: '9' }]} verbs={['dismiss']} />);
    await screen.findByText('Dismiss 1 campaign');
    const button = screen.getByTestId('bulk-dismiss');
    expect((screen.getByTestId('bulk-dismiss-reason') as HTMLSelectElement).value).toBe('');
    expect(button).toBeDisabled();
    expect(button).toHaveAttribute('title', 'Pick a reason to dismiss.');
    fireEvent.click(button);
    expect(api.executeBulk).not.toHaveBeenCalled();
  });

  it('asks again in the other order too', async () => {
    api.previewBulk.mockResolvedValueOnce(campaignPlan).mockResolvedValueOnce(leadPlan);
    const view = render(<Bar targets={[{ type: 'campaign', id: '9' }]} verbs={['dismiss']} />);
    await screen.findByText('Dismiss 1 campaign');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'handled_outside' } });
    view.rerender(<Bar targets={[]} verbs={['dismiss']} />);
    view.rerender(
      <Bar
        targets={[
          { type: 'lead', id: '1' },
          { type: 'lead', id: '2' },
        ]}
        verbs={['dismiss']}
      />,
    );
    await screen.findByText('Dismiss 2 leads');
    expect(screen.getByTestId('bulk-dismiss')).toBeDisabled();
    expect((screen.getByTestId('bulk-dismiss-reason') as HTMLSelectElement).value).toBe('');
  });
});

describe('BulkBar: the tone of the result', () => {
  it('gives a partial press a warning tone, and a done press the success tone', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 5, { alerts: 1121 })]));
    api.executeBulk.mockResolvedValue(
      press({ state: 'partial', cause: 'inner_call_cap', done: 3, held_back: 2, alerts: 640 }),
    );
    render(<Bar targets={[{ type: 'rule', id: 'r1' }]} verbs={['acknowledge']} />);
    fireEvent.click(await screen.findByText('Acknowledge 5 rules · 1,121 alerts'));
    const toast = (await screen.findByText(/^Acknowledged 640 alerts\./)).closest('[data-tone]');
    expect(toast).toHaveAttribute('data-tone', 'warn');
  });
});

describe('BulkBar: a second Undo', () => {
  const archived = preview([plan('archive', 21)], { by_type: { investigation: 21 }, count: 21, total: 21 });
  const first = press({ verb: 'archive', done: 21, count: 21, total: 21, alerts: 0, can_undo: true });

  it('offers Undo again after an undo that failed', async () => {
    api.previewBulk.mockResolvedValue(archived);
    api.executeBulk.mockResolvedValue(first);
    api.undoBulkPress.mockRejectedValueOnce(new Error('The audit trail did not take the record.'));
    // The server gave the undo back to the press.
    api.getBulkPress.mockResolvedValue(first);
    render(<Bar targets={[{ type: 'investigation', id: 'inv-1' }]} verbs={['archive']} />);
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    fireEvent.click(await screen.findByText('Undo'));
    expect(await screen.findByText('The audit trail did not take the record.')).toBeInTheDocument();
    await waitFor(() => expect(api.getBulkPress).toHaveBeenCalledWith(7));
    api.undoBulkPress.mockResolvedValueOnce(
      press({ press_id: 8, undo_of: 7, verb: 'restore', done: 21, count: 21, alerts: 0 }),
    );
    fireEvent.click(await screen.findByText('Undo'));
    await waitFor(() => expect(api.undoBulkPress).toHaveBeenCalledTimes(2));
    expect(await screen.findByText('Restored 21 items.')).toBeInTheDocument();
  });

  it('offers Undo again after an undo that restored a part', async () => {
    api.previewBulk.mockResolvedValue(archived);
    api.executeBulk.mockResolvedValue(first);
    api.undoBulkPress.mockResolvedValueOnce(
      press({
        press_id: 8,
        undo_of: 7,
        verb: 'restore',
        state: 'partial',
        done: 9,
        count: 21,
        alerts: 0,
        failed: Array.from({ length: 12 }, (_, n) => ({ type: 'investigation', id: `i-${n}`, reason: 'store' })),
      }),
    );
    api.getBulkPress.mockResolvedValue(first);
    render(<Bar targets={[{ type: 'investigation', id: 'inv-1' }]} verbs={['archive']} />);
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    fireEvent.click(await screen.findByText('Undo'));
    expect(await screen.findByText(/^Restored 9 items\. 12 items failed\./)).toBeInTheDocument();
    await waitFor(() => expect(api.getBulkPress).toHaveBeenCalledWith(7));
    expect(await screen.findByText('Undo')).toBeInTheDocument();
  });

  it('offers no Undo when the server keeps no undo for the press', async () => {
    api.previewBulk.mockResolvedValue(archived);
    api.executeBulk.mockResolvedValue(first);
    api.undoBulkPress.mockRejectedValueOnce(new Error('The press is undone.'));
    api.getBulkPress.mockResolvedValue({ ...first, can_undo: false, undone_at: '2026-12-15T10:01:00Z' });
    render(<Bar targets={[{ type: 'investigation', id: 'inv-1' }]} verbs={['archive']} />);
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    fireEvent.click(await screen.findByText('Undo'));
    expect(await screen.findByText('The press is undone.')).toBeInTheDocument();
    await waitFor(() => expect(api.getBulkPress).toHaveBeenCalledWith(7));
    expect(screen.queryByText('Undo')).toBeNull();
  });
});

// Review of the lane bulk-bar, finding 3: the message of the bar said "Restored
// 1 item." beside the fold of presses, which said "Undid the dismissal of 1
// item." for the same undo.
describe('BulkBar: the words of the undo of a Dismiss', () => {
  const dismissed = preview([plan('dismiss', 21)]);
  const first = press({ verb: 'dismiss', done: 21, count: 21, total: 21, alerts: 0, can_undo: true });
  const undo = (extra: Partial<BulkPress>) =>
    press({ press_id: 8, undo_of: 7, verb: 'restore', done: 21, count: 21, alerts: 0, ...extra });
  const start = async () => {
    api.previewBulk.mockResolvedValue(dismissed);
    api.executeBulk.mockResolvedValue(first);
    render(<Bar targets={[{ type: 'rule', id: 'ET RULE' }]} verbs={['dismiss']} />);
    fireEvent.click(await screen.findByText('Dismiss 21 rules'));
    fireEvent.click(await screen.findByText('Undo'));
  };

  it('names the dismissal in the message', async () => {
    api.undoBulkPress.mockResolvedValueOnce(undo({}));
    await start();
    expect(await screen.findByText('Undid the dismissal of 21 items.')).toBeInTheDocument();
    expect(screen.queryByText(/Restored/)).toBeNull();
  });

  it('names the dismissal in the progress line and in the message after it', async () => {
    api.undoBulkPress.mockResolvedValueOnce(undo({ state: 'running', done: 4 }));
    api.getBulkPress.mockResolvedValue(undo({}));
    await start();
    await waitFor(() =>
      expect(screen.getByTestId('bulk-line')).toHaveTextContent('Undid the dismissal of 4 of 21 items.'),
    );
    expect(await screen.findByText('Undid the dismissal of 21 items.', {}, { timeout: 4000 })).toBeInTheDocument();
  }, 10_000);

  it('names the dismissal after an undo of a part and after the second Undo', async () => {
    api.undoBulkPress.mockResolvedValueOnce(undo({ state: 'partial', done: 9, cause: 'store' }));
    api.getBulkPress.mockResolvedValue(first);
    await start();
    expect(await screen.findByText(/^Undid the dismissal of 9 items\./)).toBeInTheDocument();
    api.undoBulkPress.mockResolvedValueOnce(undo({ done: 12, count: 12 }));
    fireEvent.click(await screen.findByText('Undo'));
    expect(await screen.findByText('Undid the dismissal of 12 items.')).toBeInTheDocument();
  });
});
