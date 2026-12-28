// The result of the bar of Notifications (visual dogfood, SS-35). It read
// "Dismissed 21 items." on a page of notifications.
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

describe('the type in the result line (SS-35)', () => {
  it.each([
    ['notifications', 'Dismissed 21 notifications.'],
    // NEGATIVE CONTROL: a page of more than one type keeps the word item.
    ['needs_you', 'Dismissed 21 items.'],
  ])('names the records of %s', async (scope, words) => {
    api.previewBulk.mockResolvedValue(preview([plan('dismiss', 21)], { by_type: { notification: 21 } }));
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss' }));
    render(bar({ scope, verbs: ['dismiss'] }));
    await waitFor(() => expect(screen.getByTestId('bulk-dismiss')).toBeEnabled());
    fireEvent.click(screen.getByTestId('bulk-dismiss'));
    expect(await screen.findByText(words)).toBeInTheDocument();
  });

  it('names them in the progress line too', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('dismiss', 21)], { by_type: { notification: 21 } }));
    api.executeBulk.mockResolvedValue(press({ verb: 'dismiss', state: 'running', done: 4 }));
    render(bar({ scope: 'notifications', verbs: ['dismiss'] }));
    await waitFor(() => expect(screen.getByTestId('bulk-dismiss')).toBeEnabled());
    fireEvent.click(screen.getByTestId('bulk-dismiss'));
    await waitFor(() => expect(screen.getByTestId('bulk-line')).toHaveTextContent('Dismissed 4 of 21 notifications.'));
  });
});
