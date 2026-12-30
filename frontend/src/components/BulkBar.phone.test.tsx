// The bulk bar under 640 px, and the line with no reason picked (visual
// dogfood 2, WK2-08 and NY2-10, decision E-07). The bar held three verbs that
// were off and two labelled lists, 338 px of a window of 844 px, and its line
// named the Archive alone while the Dismiss waited too.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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

function preview(plans: BulkPlan[], by_type: BulkPreview['by_type'] = { investigation: 1 }): BulkPreview {
  const count = Object.values(by_type).reduce((a, b) => a + (b ?? 0), 0);
  return {
    proposal_id: 1,
    token: 'tok-1',
    expires_at: '2026-12-15T10:15:00Z',
    count,
    total: count,
    cap: 2000,
    by_type,
    digest: 'd',
    sample: [],
    plans,
  };
}

/** One true positive: Acknowledge takes nothing, the other two wait for a reason. */
const ONE_TP = preview([
  plan('acknowledge', 0),
  plan('dismiss', 1, { by_type: { investigation: 1 }, options: { true_positives: 1 } }),
  plan('archive', 1, { by_type: { investigation: 1 }, options: { true_positives: 1 } }),
]);
const ARCHIVE_TP =
  'Takes 1 investigation, a true positive, out of the lists. If it waits, it leaves Needs you too. Writes nothing to Security Onion.';
const BOTH = `Pick a reason to dismiss or to archive. ${ARCHIVE_TP}`;

function width(px: number) {
  vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => {
    const min = /min-width: (\d+)px/.exec(query);
    const list = { matches: min ? px >= Number(min[1]) : false, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn() };
    return list as unknown as MediaQueryList;
  });
}

type Selection = Parameters<typeof BulkBar>[0]['selection'];

function mount(answer: BulkPreview, selection: Selection = { count: 1, onClear: vi.fn() }) {
  api.previewBulk.mockResolvedValue(answer);
  render(
    <ToastProvider>
      <BulkBar
        scope="needs_you"
        targets={[{ type: 'investigation', id: 'inv-1' }]}
        allMatching={null}
        matchingTotal={0}
        verbs={['acknowledge', 'dismiss', 'archive']}
        selection={selection}
      />
    </ToastProvider>,
  );
}

/** The text that stands beside a list, and the text that the list shows. */
function words(id: string) {
  const list = screen.getByTestId(id) as HTMLSelectElement;
  const beside = [...(list.closest('label')?.childNodes ?? [])].filter((n) => n !== list).map((n) => n.textContent).join('');
  return { beside, shows: [...list.options].find((o) => o.value === list.value)?.textContent, name: list.getAttribute('aria-label') };
}

beforeEach(() => {
  for (const fn of Object.values(api)) fn.mockReset();
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe('the bar on a phone (WK2-08, E-07)', () => {
  it('hides a verb that takes nothing and names each list in the list', async () => {
    width(390);
    mount(ONE_TP);
    await screen.findByText('Archive 1 investigation');
    expect(screen.queryByTestId('bulk-acknowledge')).toBeNull();
    expect(words('bulk-dismiss-reason')).toEqual({ beside: '', shows: 'Dismiss reason', name: 'Dismiss reason' });
    expect(words('bulk-archive-reason')).toEqual({ beside: '', shows: 'Archive reason', name: 'Archive reason' });
    // A list with a reason shows its label again.
    fireEvent.change(screen.getByTestId('bulk-dismiss-reason'), { target: { value: 'expected' } });
    expect(words('bulk-dismiss-reason')).toEqual({
      beside: 'Dismiss reason',
      shows: 'Expected activity',
      name: 'Dismiss reason',
    });
  });

  it('keeps the label of an Archive that starts with a reason', async () => {
    width(390);
    mount(preview([plan('acknowledge', 0), plan('dismiss', 0), plan('archive', 1)]));
    await screen.findByText('Archive 1 investigation');
    expect(screen.queryByTestId('bulk-dismiss')).toBeNull();
    expect(screen.queryByTestId('bulk-dismiss-reason')).toBeNull();
    expect(words('bulk-archive-reason')).toEqual({
      beside: 'Archive reason',
      shows: 'Old, no action',
      name: 'Archive reason',
    });
  });

  it('keeps two names for the two Dismiss lists of leads and campaigns', async () => {
    width(390);
    const reasons = [{ value: 'benign', label: 'Benign' }];
    mount(
      preview(
        [
          plan('dismiss', 3, {
            by_type: { lead: 2, campaign: 1 },
            options: { reasons, campaign_reasons: reasons, lead_reasons: reasons },
          }),
          plan('archive', 3, { by_type: { lead: 2, campaign: 1 } }),
        ],
        { lead: 2, campaign: 1 },
      ),
    );
    await screen.findByText('Dismiss 3 items');
    expect(words('bulk-dismiss-reason')).toMatchObject({ beside: '', shows: 'Dismiss reason' });
    expect(words('bulk-dismiss-lead-reason')).toMatchObject({ beside: '', shows: 'Reason for the leads' });
  });

  it('keeps an Acknowledge that an option of the bar can turn on', async () => {
    width(390);
    mount(
      preview([plan('acknowledge', 0, { options: { include_weak: { adds_items: 1, adds_alerts: 25 } } }), plan('archive', 1)], {
        rule: 1,
      }),
    );
    fireEvent.click(await screen.findByTestId('bulk-option-include_weak'));
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 1 rule · 25 alerts');
  });

  it('states why when no verb takes the selection', async () => {
    width(390);
    mount(preview([plan('acknowledge', 0), plan('dismiss', 0), plan('archive', 0)]));
    await waitFor(() =>
      expect(screen.getByTestId('bulk-line').textContent).toBe(
        'No selected item has an alert to acknowledge. No selected item has a request of soc-ai to dismiss. No selected item can go to the archive.',
      ),
    );
    expect(screen.queryByTestId('bulk-archive')).toBeNull();
  });

  it('NEGATIVE CONTROL: a bar in place on the page keeps its form', async () => {
    width(390);
    api.previewBulk.mockResolvedValue(ONE_TP);
    render(
      <ToastProvider>
        <BulkBar
          scope="needs_you"
          targets={[{ type: 'investigation', id: 'inv-1' }]}
          allMatching={null}
          matchingTotal={0}
          verbs={['acknowledge', 'dismiss', 'archive']}
        />
      </ToastProvider>,
    );
    await screen.findByText('Archive 1 investigation');
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge');
    expect(words('bulk-archive-reason')).toMatchObject({ beside: 'Archive reason', shows: 'Pick a reason' });
  });

  it('NEGATIVE CONTROL: from 640 px the bar keeps each verb and each label', async () => {
    width(640);
    mount(ONE_TP);
    await screen.findByText('Archive 1 investigation');
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge');
    expect(words('bulk-dismiss-reason')).toMatchObject({ beside: 'Dismiss reason', shows: 'Pick a reason' });
    expect(words('bulk-archive-reason')).toMatchObject({ beside: 'Archive reason', shows: 'Pick a reason' });
  });
});

describe('the line with no reason picked (NY2-10)', () => {
  it.each([390, 1440])('names the Dismiss and the Archive at %i px', async (px) => {
    width(px);
    mount(ONE_TP);
    await screen.findByText('Archive 1 investigation');
    const line = screen.getByTestId('bulk-line');
    expect(line.textContent).toBe(BOTH);
    // The bar keeps the height of this line too, so no control moves.
    const reserved = [...(line.parentElement?.querySelectorAll('[data-reserve]') ?? [])].map((s) => s.getAttribute('data-reserve'));
    expect(reserved).toContain(BOTH);
    // One reason turns its verb on, and the line states that verb.
    fireEvent.change(screen.getByTestId('bulk-archive-reason'), { target: { value: 'duplicate' } });
    expect(line.textContent).toBe(ARCHIVE_TP);
  });

  it('NEGATIVE CONTROL: names the Archive alone when the Dismiss takes nothing', async () => {
    mount(preview([plan('dismiss', 0), plan('archive', 1, { options: { true_positives: 1 } })]));
    await screen.findByText('Archive 1 investigation');
    expect(screen.getByTestId('bulk-line').textContent).toBe(`Pick a reason to archive. ${ARCHIVE_TP}`);
  });
});
