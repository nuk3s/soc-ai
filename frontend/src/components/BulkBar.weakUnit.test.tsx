// The count of the option for weak evidence (visual dogfood, NY-03). The bar
// offered "Include 25 false positives with weak evidence" on a page with 13
// false positives: 25 was a count of alerts.
import { render, screen } from '@testing-library/react';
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

describe('the count of the option for weak evidence (NY-03)', () => {
  it.each([
    [25, true, 'Include 25 alerts with weak evidence'],
    [1, true, 'Include 1 alert with weak evidence'],
    // The store counts the false positives when the grid did not answer.
    [2, false, 'Include 2 false positives with weak evidence'],
    [1, false, 'Include 1 false positive with weak evidence'],
  ])('states %i with alerts_known %s in the unit of the count', async (adds, known, words) => {
    api.previewBulk.mockResolvedValue(
      preview([
        plan('acknowledge', 1, {
          alerts: 5,
          alerts_known: known,
          options: { include_weak: { adds_items: 0, adds_alerts: adds } },
        }),
      ]),
    );
    render(bar({ verbs: ['acknowledge'] }));
    const box = await screen.findByTestId('bulk-option-include_weak');
    expect(box.closest('label')?.textContent).toBe(words);
  });
});
