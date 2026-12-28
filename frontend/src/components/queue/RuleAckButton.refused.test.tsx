// A rule press that the server refuses (leftover L-05). The line asks to press
// again, and the focus stayed on the row.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../../lib/api';
import type { BulkPlan, BulkPreview } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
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
  alerts: 9,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
};

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-16T10:15:00Z',
  count: 1,
  total: 1,
  cap: 2000,
  by_type: { rule: 1 },
  digest: 'd',
  sample: [],
  plans: [PLAN],
};

function row(props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) {
  return (
    <ToastProvider>
      <div tabIndex={-1} data-testid="row">
        <RuleAckButton ruleName="ET INFO Telegram" count={2} confident={2} bulkWindow={{}} reasons={[]} {...props} />
        <a href="#rule">Decide on the rule</a>
      </div>
    </ToastProvider>
  );
}
const mount = (props: Partial<Parameters<typeof RuleAckButton>[0]> = {}) => render(row(props));
const ack = () => screen.getByTestId('needs-you-rule-ack') as HTMLButtonElement;
const plans = (plan: Partial<BulkPlan>) => ({ ...PREVIEW, plans: [{ ...PLAN, ...plan }] });

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(plans({ alerts: 8 }));
});

describe('the focus after a refused press (L-05)', () => {
  it.each([
    ['count_changed', 409],
    ['audit_stopped', 503],
  ])('goes back to the button after %s', async (reason, status) => {
    api.previewBulk.mockResolvedValue(plans({ alerts: 2 }));
    api.executeBulk.mockRejectedValue(new ApiError('The server refused the press. Press again.', status, reason));
    mount();
    fireEvent.click(ack());
    // The row takes the focus at the press (HoldRow of NeedsYou.tsx).
    screen.getByTestId('row').focus();
    expect((await screen.findByTestId('needs-you-rule-ack-line')).textContent).toContain('Press again.');
    await waitFor(() => expect(ack()).toHaveFocus());
  });

  it('NEGATIVE CONTROL: takes the focus from no other control', async () => {
    let refuse: (e: Error) => void = () => {};
    api.previewBulk.mockResolvedValue(plans({ alerts: 2 }));
    api.executeBulk.mockReturnValue(new Promise((_resolve, reject) => { refuse = reject; }));
    mount();
    fireEvent.click(ack());
    await waitFor(() => expect(api.executeBulk).toHaveBeenCalledTimes(1));
    const other = screen.getByRole('link', { name: 'Decide on the rule' });
    other.focus();
    await act(async () => refuse(new ApiError('Press again.', 409, 'count_changed')));
    await waitFor(() => expect(ack().disabled).toBe(false));
    expect(other).toHaveFocus();
  });
});
