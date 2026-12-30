// The line under the bulk bar (dogfood 2026-12-15). With one campaign
// selected, Dismiss waits for a reason and Archive is the only verb that
// works, and the line stated the Dismiss sentence. The line stayed on the
// verb of the last pointer, and a focus on a button kept the old line.
import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPreview } from '../lib/bulkApi';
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
    alerts: verb === 'acknowledge' ? 0 : null,
    alerts_known: true,
    writes_so: verb === 'acknowledge',
    can_undo: verb !== 'acknowledge',
    skips: [],
    options: {},
    ...extra,
  };
}

/** The answer of POST /bulk/preview for one campaign that waits on a decision. */
const ONE_CAMPAIGN: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-15T10:15:00Z',
  count: 1,
  total: 1,
  cap: 2000,
  by_type: { campaign: 1 },
  digest: 'd',
  sample: [],
  plans: [
    plan('acknowledge', 0, { by_type: {} }),
    plan('dismiss', 1, { by_type: { campaign: 1 }, options: { reasons: [{ value: 'benign', label: 'Benign' }] } }),
    plan('archive', 1, { by_type: { campaign: 1 } }),
  ],
};

const DISMISS_LINE = 'Closes 1 campaign with the reason. Writes nothing to Security Onion.';
const ARCHIVE_LINE = 'Takes 1 item out of the lists. If it waits, it leaves Needs you too. Writes nothing to Security Onion.';

function renderBar() {
  render(
    <ToastProvider>
      <BulkBar
        scope="needs_you"
        targets={[{ type: 'campaign', id: '4' }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
      />
    </ToastProvider>,
  );
}

const line = () => screen.getByTestId('bulk-line');

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(ONE_CAMPAIGN);
});

describe('the line under the bulk bar', () => {
  it('states the first verb that works when no button has the pointer or the focus', async () => {
    renderBar();
    await screen.findByText('Archive 1 campaign');
    expect(screen.getByTestId('bulk-dismiss')).toBeDisabled();
    expect(line()).toHaveTextContent(ARCHIVE_LINE);
    // NEGATIVE CONTROL: the line states no effect of the disabled Dismiss.
    expect(line()).not.toHaveTextContent(DISMISS_LINE);
    // A reason turns Dismiss on: Dismiss is the first verb that works now.
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'benign' } });
    expect(line()).toHaveTextContent(DISMISS_LINE);
  });

  it('states the verb under the pointer and goes back when the pointer leaves', async () => {
    renderBar();
    await screen.findByText('Archive 1 campaign');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'benign' } });
    fireEvent.mouseEnter(screen.getByTestId('bulk-archive'));
    expect(line()).toHaveTextContent(ARCHIVE_LINE);
    fireEvent.mouseLeave(screen.getByTestId('bulk-archive'));
    expect(line()).toHaveTextContent(DISMISS_LINE);
  });

  it('states the verb that has the focus and goes back on a blur', async () => {
    renderBar();
    await screen.findByText('Archive 1 campaign');
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'benign' } });
    fireEvent.mouseEnter(screen.getByTestId('bulk-archive'));
    fireEvent.mouseLeave(screen.getByTestId('bulk-archive'));
    act(() => screen.getByTestId('bulk-archive').focus());
    expect(line()).toHaveTextContent(ARCHIVE_LINE);
    act(() => screen.getByTestId('bulk-archive').blur());
    expect(line()).toHaveTextContent(DISMISS_LINE);
    act(() => screen.getByTestId('bulk-archive').focus());
    act(() => screen.getByTestId('bulk-dismiss').focus());
    expect(line()).toHaveTextContent(DISMISS_LINE);
  });
});
