// The bulk bar after the recheck of round 2 (console lane): a label keeps
// its count while the bar reads the plan again, a new selection waits with
// the plain verbs, each verb and its reason wrap as one unit, and the line
// keeps room for the longest sentence of a verb.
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

function plan(verb: BulkPlan['verb'], applies: number): BulkPlan {
  return {
    verb,
    applies,
    alerts: null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
  };
}

function preview(plans: BulkPlan[]): BulkPreview {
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
  };
}

function failedPress(): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 0,
    skipped: [],
    failed: [{ type: 'investigation', id: 'inv-1', reason: 'The store did not answer.' }],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 21,
    total: 21,
    alerts: 0,
    alerts_planned: null,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
  } as unknown as BulkPress;
}

function bar(id: string) {
  return (
    <ToastProvider>
      <BulkBar
        scope="investigations"
        targets={[{ type: 'investigation', id }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
      />
    </ToastProvider>
  );
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});

describe('BulkBar after the recheck of round 2', () => {
  it('keeps the count of a label while it reads the plan again after a press (RC-CON-12)', async () => {
    api.previewBulk.mockResolvedValueOnce(preview([plan('archive', 21)]));
    api.previewBulk.mockReturnValue(new Promise(() => {}));
    api.executeBulk.mockResolvedValue(failedPress());
    render(bar('inv-1'));
    fireEvent.click(await screen.findByText('Archive 21 investigations'));
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('bulk-archive')).toHaveTextContent('Archive 21 investigations');
    expect(screen.getByTestId('bulk-archive')).toBeDisabled();
  });

  it('waits with the plain verbs on a new selection and states no zero (WALK-13)', async () => {
    api.previewBulk.mockResolvedValueOnce(preview([plan('archive', 0)]));
    api.previewBulk.mockReturnValue(new Promise(() => {}));
    const { rerender } = render(bar('inv-1'));
    await waitFor(() =>
      expect(screen.getByTestId('bulk-archive')).toHaveAttribute('title', 'No selected item can go to the archive.'),
    );
    rerender(bar('inv-2'));
    const archive = screen.getByTestId('bulk-archive');
    expect(archive).toHaveTextContent(/^Archive$/);
    expect(archive).toBeDisabled();
    await waitFor(() => expect(archive).toHaveAttribute('title', 'soc-ai reads the selection.'));
    expect(screen.queryByText(/0 investigations/)).toBeNull();
  });

  it('wraps each verb with its reason as one unit (RC-CON-08)', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 21), plan('archive', 21)]));
    render(bar('inv-1'));
    await screen.findByText('Archive 21 investigations');
    const unit = screen.getByTestId('bulk-unit-archive');
    expect(unit).toContainElement(screen.getByTestId('bulk-archive'));
    expect(unit).toContainElement(screen.getByTestId('bulk-archive-reason'));
    expect(unit.className).toContain('flex');
  });

  it('keeps room in the line for the sentence of each verb (RC-CON-01)', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 21), plan('archive', 21)]));
    render(bar('inv-1'));
    await screen.findByText('Archive 21 investigations');
    const line = screen.getByTestId('bulk-line');
    const stack = line.parentElement as HTMLElement;
    expect(stack.className).toContain('stable-stack');
    const reserved = [...stack.querySelectorAll('[data-reserve]')].map((el) => el.getAttribute('data-reserve'));
    expect(reserved).toEqual([
      screen.getByTestId('bulk-acknowledge').getAttribute('title'),
      screen.getByTestId('bulk-archive').getAttribute('title'),
    ]);
    // The reserves add no text to the line or to the page.
    expect(stack.textContent).toBe(line.textContent);
    // A hover changes the sentence of the line, and the reserves stay.
    fireEvent.mouseEnter(screen.getByTestId('bulk-archive'));
    expect(line).toHaveTextContent(screen.getByTestId('bulk-archive').getAttribute('title') ?? 'none');
    expect(stack.querySelectorAll('[data-reserve]')).toHaveLength(2);
  });
});
