// The banner of the failed automatic acknowledges after the dogfood
// (2026-12-16). The banner always holds the reason filter, so the plan
// offered "Keep acknowledging these rules for 30 days" off with the sentence
// "Set the time filter to all and clear the reason to offer it." The banner
// offers no way to clear the reason, so the step did not work. The banner
// now leaves the option out.
import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { BulkPlan, BulkPreview } from '../../lib/bulkApi';
import { ToastProvider } from '../../lib/toast';
import { BulkBar } from '../BulkBar';
import { RuleBanner } from './NeedsYouRules';

const api = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));

vi.mock('../../lib/bulkApi', () => api);

const PLAN: BulkPlan = {
  verb: 'acknowledge',
  applies: 33,
  alerts: 384,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {
    include_weak: { adds_items: 1, adds_alerts: 3 },
    standing: { disabled: 'A standing decision acts on the whole rule. Set the time filter to all and clear the reason to offer it.' },
  },
};

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok-1',
  expires_at: '2026-12-16T10:15:00Z',
  count: 33,
  total: 33,
  cap: 2000,
  by_type: { rule: 33 },
  digest: 'd',
  sample: [],
  plans: [PLAN],
};

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
  api.previewBulk.mockResolvedValue(PREVIEW);
});

describe('the banner of the failed automatic acknowledges', () => {
  it('leaves the standing option out, and keeps the weak option', async () => {
    render(
      <ToastProvider>
        <RuleBanner
          failed={{ alerts: 387, rules: 33, first: '2026-12-10T00:00:00Z', last: '2026-12-15T00:00:00Z' }}
          bulkWindow={{}}
          onDone={vi.fn()}
        />
      </ToastProvider>,
    );
    await waitFor(() => expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 33 rules · 384 alerts'));
    expect(screen.getByTestId('bulk-option-include_weak')).toBeTruthy();
    expect(screen.queryByTestId('bulk-option-standing')).toBeNull();
    expect(screen.queryByText(/clear the reason to offer it/)).toBeNull();
  });

  it('NEGATIVE CONTROL: the bar of a page selection keeps the standing option', async () => {
    render(
      <ToastProvider>
        <BulkBar
          scope="needs_you"
          targets={[{ type: 'rule', id: 'ET A' }]}
          allMatching={null}
          matchingTotal={1}
          verbs={['acknowledge']}
        />
      </ToastProvider>,
    );
    expect(await screen.findByTestId('bulk-option-standing')).toBeTruthy();
  });
});
