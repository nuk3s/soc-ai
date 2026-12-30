// The Archive of a set that holds a true positive (visual dogfood, HHC-24 with
// D-16). The reason started on "Old, no action", so one press took the true
// positives out of the lists.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPress, BulkPreview } from '../lib/bulkApi';
import { ToastProvider } from '../lib/toast';
import { BulkBar } from './BulkBar';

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

type BarProps = Parameters<typeof BulkBar>[0];

function bar(props: Partial<BarProps> = {}) {
  return (
    <ToastProvider>
      <BulkBar
        scope="needs_you"
        targets={[{ type: 'investigation', id: 'inv-1' }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
        {...props}
      />
    </ToastProvider>
  );
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

describe('the reason of an Archive with a true positive (HHC-24, D-16)', () => {
  const answer = (tps: number) =>
    preview([plan('archive', 21, tps ? { options: { true_positives: tps } } : {})]);

  it('starts empty, and the button waits for a reason', async () => {
    api.previewBulk.mockResolvedValue(answer(6));
    api.executeBulk.mockResolvedValue(press());
    render(bar({ verbs: ['archive'] }));
    await waitFor(() => expect(screen.getByTestId('bulk-archive').textContent).toBe('Archive 21 investigations'));
    const button = screen.getByTestId('bulk-archive');
    const reason = screen.getByTestId('bulk-archive-reason') as HTMLSelectElement;
    expect(reason.value).toBe('');
    expect(reason.selectedOptions[0].textContent).toBe('Pick a reason');
    expect(button).toBeDisabled();
    // The line states the true positives before the pick.
    const words =
      'Takes 21 investigations out of the lists, 6 of them true positives. Those that wait leave Needs you too. Writes nothing to Security Onion.';
    expect(button).toHaveAttribute('title', `Pick a reason to archive. ${words}`);
    expect(screen.getByTestId('bulk-line').textContent).toBe(`Pick a reason to archive. ${words}`);
    fireEvent.change(reason, { target: { value: 'duplicate' } });
    expect(button).toBeEnabled();
    expect(screen.getByTestId('bulk-line').textContent).toBe(words);
    fireEvent.click(button);
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    expect(api.executeBulk.mock.calls[0][0]).toMatchObject({ verb: 'archive', reason: 'duplicate' });
  });

  it('empties a reason that came from a set with no true positive', async () => {
    api.previewBulk.mockResolvedValueOnce(answer(0)).mockResolvedValue(answer(1));
    const { rerender } = render(bar({ verbs: ['archive'] }));
    const reason = (await screen.findByTestId('bulk-archive-reason')) as HTMLSelectElement;
    fireEvent.change(reason, { target: { value: 'test_activity' } });
    rerender(bar({ verbs: ['archive'], targets: [{ type: 'investigation', id: 'inv-2' }] }));
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(2));
    await waitFor(() => expect((screen.getByTestId('bulk-archive-reason') as HTMLSelectElement).value).toBe(''));
    expect(screen.getByTestId('bulk-archive')).toBeDisabled();
  });

  it('keeps a picked reason while the set grows', async () => {
    api.previewBulk.mockResolvedValueOnce(answer(1)).mockResolvedValue(answer(2));
    const { rerender } = render(bar({ verbs: ['archive'] }));
    fireEvent.change(await screen.findByTestId('bulk-archive-reason'), { target: { value: 'duplicate' } });
    rerender(bar({ verbs: ['archive'], targets: [{ type: 'investigation', id: 'inv-2' }] }));
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByTestId('bulk-archive')).toBeEnabled());
    expect((screen.getByTestId('bulk-archive-reason') as HTMLSelectElement).value).toBe('duplicate');
  });

  it('empties the reason for the next set of true positives', async () => {
    api.previewBulk.mockResolvedValue(answer(1));
    const { rerender } = render(bar({ verbs: ['archive'] }));
    fireEvent.change(await screen.findByTestId('bulk-archive-reason'), { target: { value: 'duplicate' } });
    rerender(bar({ verbs: ['archive'], targets: [] }));
    expect(screen.queryByTestId('bulk-archive-reason')).toBeNull();
    rerender(bar({ verbs: ['archive'], targets: [{ type: 'investigation', id: 'inv-2' }] }));
    expect(((await screen.findByTestId('bulk-archive-reason')) as HTMLSelectElement).value).toBe('');
    expect(screen.getByTestId('bulk-archive')).toBeDisabled();
  });

  it('NEGATIVE CONTROL: a set with no true positive keeps the first reason', async () => {
    api.previewBulk.mockResolvedValue(answer(0));
    render(bar({ verbs: ['archive'] }));
    await waitFor(() => expect(screen.getByTestId('bulk-archive')).toBeEnabled());
    expect((screen.getByTestId('bulk-archive-reason') as HTMLSelectElement).value).toBe('old_no_action');
    expect(screen.queryByRole('option', { name: 'Pick a reason' })).toBeNull();
  });
});
