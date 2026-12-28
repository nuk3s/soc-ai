// The flag of a page that wants no filled verb (visual dogfood, AL-27 and
// WK-36 with D-01). Alerts sets it for a selection with no verdict or with a
// true positive.
import { render, screen, waitFor } from '@testing-library/react';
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

describe('the flag noFilledVerb (D-01)', () => {
  const variants = () =>
    ['acknowledge', 'dismiss', 'archive'].map((v) => screen.getByTestId(`bulk-${v}`).getAttribute('data-variant'));

  it('fills no button, and changes no other thing', async () => {
    api.previewBulk.mockResolvedValue(preview([plan('acknowledge', 2, { alerts: 6 }), plan('archive', 2)]));
    const { rerender } = render(bar({ noFilledVerb: true }));
    await waitFor(() => expect(screen.getByTestId('bulk-acknowledge')).toBeEnabled());
    expect(variants()).toEqual(['secondary', 'secondary', 'secondary']);
    const label = screen.getByTestId('bulk-acknowledge').textContent;
    // NEGATIVE CONTROL: with no flag the first verb that applies is filled.
    rerender(bar());
    expect(variants()).toEqual(['primary', 'secondary', 'secondary']);
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe(label);
  });
});
