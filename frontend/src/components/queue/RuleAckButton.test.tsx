// The Acknowledge of one rule row of Needs you after the integrated review
// (2026-12-15). A failed read of the running press ended the press of the
// button, and the toast of a partial press took the tone of a success.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPress, BulkPreview } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
import { POLL_MS } from '../BulkBar';
import { RuleAckButton } from './NeedsYouRules';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../../lib/bulkApi', () => api);
vi.mock('../../lib/needsYou', async () => {
  const actual = await vi.importActual<typeof import('../../lib/needsYou')>('../../lib/needsYou');
  return { ...actual, refreshNeedsYou: vi.fn() };
});

const PLAN: BulkPlan = {
  verb: 'acknowledge',
  applies: 1,
  alerts: 520,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
};

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-15T10:15:00Z',
  count: 1,
  total: 1,
  cap: 2000,
  by_type: { rule: 1 },
  digest: 'd',
  sample: [],
  plans: [PLAN],
};

function press(extra: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 7,
    state: 'done',
    verb: 'acknowledge',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: '',
    note: '',
    done: 1,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 1,
    total: 1,
    alerts: 520,
    alerts_planned: 520,
    can_undo: false,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...extra,
  };
}

function mount(onDone = vi.fn()) {
  render(
    <ToastProvider>
      <RuleAckButton ruleName="ET USER_AGENTS Steam" count={520} confident={520} bulkWindow={{}} reasons={[]} onDone={onDone} />
    </ToastProvider>,
  );
  return onDone;
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(PREVIEW);
});

describe('RuleAckButton', () => {
  it('reads again after a failed read of the running press', async () => {
    api.executeBulk.mockResolvedValue(press({ state: 'running', done: 0, alerts: 0 }));
    api.getBulkPress.mockRejectedValueOnce(new Error('The request timed out.')).mockResolvedValue(press());
    const onDone = mount();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1), { timeout: POLL_MS * 4 });
    expect(api.getBulkPress).toHaveBeenCalledTimes(2);
    expect(await screen.findByText('Acknowledged 520 alerts.')).toBeInTheDocument();
    expect(screen.queryByText('The request timed out.')).toBeNull();
  }, 10_000);

  it('gives a partial press a warning tone', async () => {
    api.executeBulk.mockResolvedValue(press({ state: 'partial', cause: 'grid', held_back: 1, done: 0, alerts: 300 }));
    mount();
    fireEvent.click(screen.getByTestId('needs-you-rule-ack'));
    const toast = (await screen.findByText(/^Acknowledged 300 alerts\./)).closest('[data-tone]');
    expect(toast).toHaveAttribute('data-tone', 'warn');
  });
});
