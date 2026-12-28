// A verb that takes no record of the selection (visual dogfood, NY-17 with
// D-27). The bar read "Acknowledge 0 investigations · 0 alerts".
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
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

describe('a verb that takes nothing (NY-17, D-27)', () => {
  it('shows its plain name, stays off and keeps its reason', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('acknowledge', 0, { alerts: 0 }), plan('dismiss', 0), plan('archive', 21)]),
    );
    render(bar());
    // NEGATIVE CONTROL: a verb that takes a record states its count.
    await waitFor(() => expect(screen.getByTestId('bulk-archive').textContent).toBe('Archive 21 investigations'));
    const ack = screen.getByTestId('bulk-acknowledge');
    expect(ack.textContent).toBe('Acknowledge');
    expect(ack).toBeDisabled();
    expect(ack).toHaveAttribute('title', 'No selected item has an alert to acknowledge.');
    expect(screen.getByTestId('bulk-dismiss').textContent).toBe('Dismiss');
  });

  it('states the count again when an option adds a record', async () => {
    api.previewBulk.mockResolvedValue(
      preview([plan('acknowledge', 0, { alerts: 0, options: { include_weak: { adds_items: 1, adds_alerts: 25 } } })], {
        by_type: { rule: 1 },
      }),
    );
    render(bar({ verbs: ['acknowledge'] }));
    fireEvent.click(await screen.findByTestId('bulk-option-include_weak'));
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 1 rule · 25 alerts');
    expect(screen.getByTestId('bulk-acknowledge')).toBeEnabled();
  });
});
