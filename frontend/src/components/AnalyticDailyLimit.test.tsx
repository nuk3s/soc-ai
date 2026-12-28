// Lab round 2026-11-22, AN1. soc-ai moved one analytic back to shadow after
// each of three approvals, after 12, 9 and 98 minutes. The Approve control
// stated no limit and offered no way to change one, and the hits view showed
// a bare "shadow" badge over the hold.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getHuntCatalog: vi.fn(),
  markAnalyticShadowHitsRead: vi.fn(),
  markShadowHitRead: vi.fn(),
  setAnalyticStatus: vi.fn(),
}));

import {
  getAnalytic,
  getAnalyticHits,
  getHuntCatalog,
  markAnalyticShadowHitsRead,
  setAnalyticStatus,
  type AnalyticDailyLimit,
  type AnalyticDetail,
  type AnalyticHit,
  type AnalyticHitGroup,
  type AnalyticRow,
} from '../lib/api';
import { approveLimitLine } from '../lib/tooltips';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticActions, limitPrefill, limitToSend } from './AnalyticDrawer';
import { AnalyticHits } from './AnalyticHits';
import { onRow } from '../test/rowNames';

const ID = 'profile-connection-rate-spiked';
const HOLD = 'The analytic wrote 6 hits in 2 hours since its approval to live. Its daily hit limit is 3.';

const LIMIT: AnalyticDailyLimit = {
  limit: 3,
  file_limit: 3,
  set_by: null,
  set_at: null,
  count_24h: 6,
  largest_day_7d: 9,
};

const row = (over: Partial<AnalyticRow> = {}): AnalyticRow =>
  ({
    id: ID,
    title: 'A host connection rate rises far above its own baseline',
    level: 'medium',
    evaluator: 'profile',
    scope_kind: 'host',
    tier: 'shipped',
    status: 'shadow',
    no_benign_baseline: false,
    observations_7d: 0,
    leads_7d: 0,
    hunted_7d: 0,
    dismissed_7d: 0,
    shadow_hits_7d: 0,
    unread_shadow_hits: 0,
    held_by_system: HOLD,
    daily_limit: LIMIT,
    ...over,
  }) as AnalyticRow;

const mountActions = (analytic: AnalyticRow) =>
  render(
    <MemoryRouter>
      <AnalyticActions analytic={analytic} />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(setAnalyticStatus).mockResolvedValue({} as never);
  vi.mocked(markAnalyticShadowHitsRead).mockResolvedValue({ read: 0 });
  vi.mocked(getHuntCatalog).mockRejectedValue(new Error('not read'));
  vi.mocked(getAnalytic).mockResolvedValue({ ...row(), versions: [] } as unknown as AnalyticDetail);
});

describe('the words of the limit', () => {
  it('states the count against the limit in the form of the contract', () => {
    expect(approveLimitLine(6, 3)).toBe(
      'The analytic recorded 6 hits in the last 24 hours. The daily hit limit is 3. ' +
        'soc-ai moves the analytic back to shadow above the limit.',
    );
    expect(approveLimitLine(1, 3)).toContain('recorded 1 hit in');
  });

  it('prefills the largest day only when it is above the limit in force', () => {
    expect(limitPrefill(LIMIT)).toBe('9');
    expect(limitPrefill({ ...LIMIT, largest_day_7d: 3 })).toBe('');
    expect(limitPrefill(null)).toBe('');
  });

  it('sends no limit for an empty field or the limit in force, and refuses no number', () => {
    expect(limitToSend('', LIMIT)).toBeUndefined();
    expect(limitToSend('3', LIMIT)).toBeUndefined();
    expect(limitToSend('9', LIMIT)).toBe(9);
    expect(limitToSend('2.5', LIMIT)).toBeNull();
    expect(limitToSend('0', LIMIT)).toBeNull();
    expect(limitToSend('9', null)).toBeUndefined();
  });
});

describe('the Approve control of the Analytics tab and the drawer', () => {
  it('states the count and the limit before the press, and sends the prefilled limit', async () => {
    mountActions(row());
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(screen.getByTestId('approve-daily-limit-line').textContent).toBe(approveLimitLine(6, 3));
    expect(screen.getByTestId('approve-daily-limit').textContent).toContain(
      'The largest count of one day in the last 7 days is 9.',
    );
    const field = screen.getByTestId('approve-daily-limit-input') as HTMLInputElement;
    expect(field.value).toBe('9');
    fireEvent.change(screen.getByPlaceholderText('Why it goes live'), {
      target: { value: 'the hits are real work' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() =>
      expect(setAnalyticStatus).toHaveBeenCalledWith(ID, 'live', 'the hits are real work', 9),
    );
  });

  it('NEGATIVE CONTROL: an empty field approves with the limit in force and sends no limit', async () => {
    mountActions(row());
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    fireEvent.change(screen.getByTestId('approve-daily-limit-input'), { target: { value: '' } });
    fireEvent.change(screen.getByPlaceholderText('Why it goes live'), {
      target: { value: 'the hits are real work' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
    await waitFor(() =>
      expect(setAnalyticStatus).toHaveBeenCalledWith(ID, 'live', 'the hits are real work'),
    );
  });

  it('holds Confirm while the field holds no whole number', () => {
    mountActions(row());
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    fireEvent.change(screen.getByTestId('approve-daily-limit-input'), { target: { value: '2.5' } });
    fireEvent.change(screen.getByPlaceholderText('Why it goes live'), {
      target: { value: 'the hits are real work' },
    });
    expect(screen.getByRole('alert').textContent).toBe('Type the new daily hit limit as a whole number.');
    expect((screen.getByRole('button', { name: 'Confirm' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('names the analyst who raised the limit', () => {
    mountActions(row({ daily_limit: { ...LIMIT, limit: 9, set_by: 'analyst2', largest_day_7d: 9 } }));
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    const box = screen.getByTestId('approve-daily-limit').textContent ?? '';
    expect(box).toContain('The analyst analyst2 set this limit. The definition of the analytic sets a limit of 3.');
    expect(box).toContain('The daily hit limit is 9.');
    expect((screen.getByTestId('approve-daily-limit-input') as HTMLInputElement).value).toBe('');
  });

  it('NEGATIVE CONTROL: an analytic with no limit in its file shows no limit box', () => {
    mountActions(row({ daily_limit: null }));
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    expect(screen.queryByTestId('approve-daily-limit')).toBeNull();
  });
});

// ── the hits view ────────────────────────────────────────────────────────────

const hit = (id: number): AnalyticHit =>
  ({
    id,
    analytic_id: ID,
    analytic_title: 'A host connection rate rises far above its own baseline',
    analytic_status: 'shadow',
    recorded_in_shadow: true,
    tier: 'shipped',
    entity_kind: 'host',
    entity_key: `10.20.30.${id}`,
    born_at: new Date().toISOString(),
    first_seen_at: new Date().toISOString(),
    occurrences: 1,
    summary: null,
    state: 'hit',
    missing: [],
    receipts: {
      matched_ids: ['a1'],
      matched_fields: [],
      dry_run: null,
      overlap: [],
      baseline: null,
      complete: true,
      missing: [],
    },
    read: false,
    lead_id: null,
    lead_status: null,
    document_count: 1,
  }) as unknown as AnalyticHit;

const group = (over: Partial<AnalyticHitGroup> = {}): AnalyticHitGroup => ({
  analytic_id: ID,
  analytic_title: 'A host connection rate rises far above its own baseline',
  analytic_status: 'shadow',
  tier: 'shipped',
  analytic_exists: true,
  hits: 1,
  unread: 1,
  machines: 1,
  accounts: 0,
  newest_at: new Date().toISOString(),
  held_by_system: HOLD,
  ...over,
});

const mountHits = (g: AnalyticHitGroup) => {
  vi.mocked(getAnalyticHits).mockResolvedValue({
    hits: [hit(1)],
    counts: { all: 1, unread: 1, live: 0, shadow: 1 },
    window: { days: 7, in_window: 1, older_unread: 0 },
    groups: [g],
  });
  return render(
    <MemoryRouter initialEntries={['/hunts']}>
      <ShellProvider>
        <Routes>
          <Route path="/hunts" element={<AnalyticHits />} />
        </Routes>
      </ShellProvider>
    </MemoryRouter>,
  );
};

describe('the hits view', () => {
  it('states the move by soc-ai and its reason beside the shadow badge', async () => {
    mountHits(group());
    const block = await screen.findByTestId(`analytic-group-${ID}`);
    expect(within(block).getByTestId('analytic-group-held').textContent).toBe(
      `Paused by soc-ai. ${HOLD}`,
    );
  });

  it('NEGATIVE CONTROL: an analyst shadow shows the badge alone', async () => {
    mountHits(group({ held_by_system: null }));
    const block = await screen.findByTestId(`analytic-group-${ID}`);
    expect(within(block).queryByTestId('analytic-group-held')).toBeNull();
  });

  it('states the count against the limit at Approve and sends the new limit', async () => {
    mountHits(group());
    const block = await screen.findByTestId(`analytic-group-${ID}`);
    fireEvent.click(within(block).getByRole('button', { name: onRow('Approve analytic') }));
    expect((await within(block).findByTestId('approve-daily-limit-line')).textContent).toBe(
      approveLimitLine(6, 3),
    );
    fireEvent.change(within(block).getByTestId('approve-daily-limit-input'), {
      target: { value: '12' },
    });
    fireEvent.change(within(block).getByPlaceholderText('Why it goes live'), {
      target: { value: 'the hits are real work' },
    });
    fireEvent.click(within(block).getByRole('button', { name: onRow('Confirm') }));
    await waitFor(() =>
      expect(setAnalyticStatus).toHaveBeenCalledWith(ID, 'live', 'the hits are real work', 12),
    );
  });
});
