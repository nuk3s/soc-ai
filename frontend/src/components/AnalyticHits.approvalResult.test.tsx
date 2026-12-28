// Dogfood of 1.6.2, HHC-38 and HHC-39. A press of Confirm on "Approve
// analytic" took the group off the list. No line stated the result, and the
// focus went to the body of the page. The form counted "observations" against
// a limit of hits, and named "the limit of the file".
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getAnalytic: vi.fn(),
  getAnalyticHits: vi.fn(),
  getHuntCatalog: vi.fn(),
  markAnalyticShadowHitsRead: vi.fn(),
  setAnalyticStatus: vi.fn(),
}));

import {
  ApiError,
  getAnalytic,
  getAnalyticHits,
  getHuntCatalog,
  markAnalyticShadowHitsRead,
  setAnalyticStatus,
  type AnalyticDetail,
  type AnalyticHit,
  type AnalyticHits as HitsPage,
} from '../lib/api';
import { onRow } from '../test/rowNames';
import { ShellProvider } from '../shell/ShellContext';
import { AnalyticHits } from './AnalyticHits';

const TITLE = 'A host connection rate rises far above its own baseline';
const HIT: AnalyticHit = {
  id: 1,
  analytic_id: 'profile-rate',
  analytic_title: TITLE,
  tier: 'shipped',
  recorded_in_shadow: true,
  analytic_status: 'shadow',
  entity_kind: 'host',
  entity_key: '192.0.2.1',
  born_at: new Date(Date.now() - 3_600_000).toISOString(),
  first_seen_at: new Date(Date.now() - 3_600_000).toISOString(),
  occurrences: 1,
  summary: null,
  state: 'hit',
  missing: [],
  receipts: { complete: true } as AnalyticHit['receipts'],
  read: false,
  lead_id: null,
  lead_status: null,
  document_count: 1,
};
const FULL: HitsPage = { hits: [HIT], counts: { all: 1, unread: 1, live: 0, shadow: 1 } };
const EMPTY: HitsPage = { hits: [], counts: { all: 0, unread: 0, live: 0, shadow: 0 } };
const LIMIT = { limit: 10, file_limit: 10, set_by: null, set_at: null, count_24h: 1, largest_day_7d: 1 };

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/hunts']}>
      <ShellProvider>
        <AnalyticHits />
      </ShellProvider>
    </MemoryRouter>,
  );

const decide = async (button: string, placeholder: string) => {
  const group = await screen.findByTestId('analytic-group-profile-rate');
  fireEvent.click(within(group).getByRole('button', { name: onRow(button) }));
  fireEvent.change(within(group).getByPlaceholderText(placeholder), { target: { value: 'the week is clean' } });
  fireEvent.click(within(group).getByRole('button', { name: onRow('Confirm') }));
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getHuntCatalog).mockRejectedValue(new Error('not read'));
  vi.mocked(getAnalytic).mockResolvedValue({ daily_limit: LIMIT } as unknown as AnalyticDetail);
  vi.mocked(getAnalyticHits).mockResolvedValue(FULL);
  vi.mocked(markAnalyticShadowHitsRead).mockResolvedValue({ read: 1 });
  // The group leaves the list after the decision.
  vi.mocked(setAnalyticStatus).mockImplementation(async () => {
    vi.mocked(getAnalyticHits).mockResolvedValue(EMPTY);
    return {} as never;
  });
});

describe('the result of a decision on an analytic', () => {
  it.each([
    ['Approve analytic', 'Why it goes live', `The analytic ${TITLE} is live.`],
    ['Reject analytic', 'Why it is rejected', `The analytic ${TITLE} is retired.`],
  ])('states the result of %s after the group left, and takes the focus', async (button, placeholder, text) => {
    mount();
    await decide(button, placeholder);
    const line = await screen.findByTestId('analytic-decision-result');
    await waitFor(() => expect(screen.queryByTestId('analytic-group-profile-rate')).toBeNull());
    expect(line.getAttribute('role')).toBe('status');
    expect(line.textContent).toBe(text);
    expect(screen.getAllByTestId('analytic-decision-result')).toEqual([line]);
    expect(document.activeElement).toBe(line);
  });

  it('NEGATIVE CONTROL: a refusal states no result and keeps the group', async () => {
    vi.mocked(setAnalyticStatus).mockRejectedValue(new ApiError('Type 10 or more.', 409, 'limit_low'));
    mount();
    await decide('Approve analytic', 'Why it goes live');
    expect((await screen.findByTestId('analytic-group-failed')).textContent).toContain('Type 10 or more.');
    expect(screen.queryByTestId('analytic-decision-result')).toBeNull();
    expect(screen.getByTestId('analytic-group-profile-rate')).toBeTruthy();
  });

  it('states the result beside the failed read of the hits', async () => {
    vi.mocked(setAnalyticStatus).mockResolvedValue({} as never);
    vi.mocked(markAnalyticShadowHitsRead).mockRejectedValue(new Error('down'));
    mount();
    await decide('Approve analytic', 'Why it goes live');
    expect((await screen.findByTestId('analytic-decision-result')).textContent).toBe(
      `The analytic ${TITLE} is live.`,
    );
    expect(screen.getByTestId('analytic-group-failed').textContent).toBe(
      'The hits were not marked read. Try Mark read again.',
    );
  });
});

describe('the words of the approve form', () => {
  it('counts hits against the daily hit limit, and names the definition of the analytic', async () => {
    mount();
    const group = await screen.findByTestId('analytic-group-profile-rate');
    fireEvent.click(within(group).getByRole('button', { name: onRow('Approve analytic') }));
    const form = await within(group).findByTestId('approve-daily-limit');
    expect(within(form).getByTestId('approve-daily-limit-line').textContent).toBe(
      'The analytic recorded 1 hit in the last 24 hours. The daily hit limit is 10. ' +
        'soc-ai moves the analytic back to shadow above the limit.',
    );
    expect(form.textContent).toContain(
      'Leave the field empty to keep the limit of 10. The lowest limit is 10. The definition of the analytic sets it.',
    );
    expect(form.textContent).toContain('New daily hit limit');
    expect(form.textContent).not.toMatch(/observation|limit of the file/);
  });

  it('names the analyst who set the limit, and the limit of the definition', async () => {
    vi.mocked(getAnalytic).mockResolvedValue({
      daily_limit: { ...LIMIT, limit: 20, set_by: 'analyst1' },
    } as unknown as AnalyticDetail);
    mount();
    const group = await screen.findByTestId('analytic-group-profile-rate');
    fireEvent.click(within(group).getByRole('button', { name: onRow('Approve analytic') }));
    expect((await within(group).findByTestId('approve-daily-limit')).textContent).toContain(
      'The analyst analyst1 set this limit. The definition of the analytic sets a limit of 10.',
    );
  });
});
