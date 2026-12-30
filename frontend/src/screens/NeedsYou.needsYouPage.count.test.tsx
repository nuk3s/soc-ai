// Second visual dogfood of 2026-12-27 (lane needs-you-page). Under a time
// range the header stated a total that was no count of the page: "2 of 30
// items" beside the chips 0, 0, 0, 0, and 2 (NY2-03, decision E-04).
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem, type NeedsYouItems } from '../lib/api';

const inv = (id: string): NeedsYouItem => ({
  type: 'investigation',
  id,
  title: `ET SCAN Example ${id}`,
  detail: 'The verdict needs more info.',
  since: '2026-08-12T10:00:00Z',
  href: `/investigation/${id}`,
  stage: null,
  verdict: 'needs_more_info',
  part: 'threat',
  ageGroup: 'week',
});
const alerts = (count: number, floor = false): NeedsYouItem => ({
  type: 'alerts',
  id: 'alerts',
  title: 'Alert groups with no verdict',
  detail: '',
  since: null,
  href: '/alerts',
  stage: null,
  verdict: 'untriaged',
  count,
  floor,
  part: 'housekeeping',
  ageGroup: 'older',
});

const answer = (over: Partial<NeedsYouItems>): NeedsYouItems => ({
  items: [inv('a'), alerts(2)],
  total: 59,
  matching: 3,
  // The threat decisions and the rules of every age, and the groups of the window.
  window_total: 30,
  counts_by_type: { investigation: 1, rule: 0, lead: 0, campaign: 0, alert_group: 2 },
  unknown: [],
  ...over,
});

const total = async (path: string, over: Partial<NeedsYouItems> = {}) => {
  vi.mocked(getNeedsYouItems).mockResolvedValue(answer(over));
  render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
  return (await screen.findByTestId('needs-you-total')).textContent;
};
/** The sum of the counts of the chips. */
const chips = () =>
  ['campaign', 'investigation', 'lead', 'rule', 'alerts'].reduce(
    (sum, type) => sum + Number(/\d+/.exec(screen.getByTestId(`needs-you-filter-${type}`).textContent ?? '')?.[0] ?? 0),
    0,
  );

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
});

describe('the count of the header under a time range', () => {
  it('states the sum of the chips', async () => {
    expect(await total('/needs-you?range=older:30d')).toBe('3 items, older than 30 days.');
    expect(chips()).toBe(3);
  });

  it('states one type out of the sum of the chips', async () => {
    expect(await total('/needs-you?range=older:30d&type=investigation')).toBe(
      '1 of 3 items, of the type investigation, older than 30 days.',
    );
    cleanup();
    // The chip and the header count the alert groups alike.
    expect(await total('/needs-you?range=older:30d&type=alerts')).toBe(
      '2 of 3 items, of the type alert group, older than 30 days.',
    );
    expect(chips()).toBe(3);
  });

  it('states the count alone under a reason', async () => {
    const rules = { items: [], matching: 0, counts_by_type: { investigation: 0, rule: 4, lead: 0, campaign: 0, alert_group: 0 } };
    expect(await total('/needs-you?range=older:30d&reason=weak', rules)).toMatch(
      /^4 items, older than 30 days, with the hold reason /,
    );
    cleanup();
    expect(await total('/needs-you?range=older:30d&reason=weak&type=rule', rules)).toMatch(
      /^4 items, of the type rule, older than 30 days, with the hold reason /,
    );
  });

  it('marks a floor on the count that holds it', async () => {
    const floor = { items: [inv('a'), alerts(2, true)] };
    expect(await total('/needs-you?range=older:30d', floor)).toBe('At least 3 items, older than 30 days.');
    cleanup();
    // The read of the investigations is whole.
    expect(await total('/needs-you?range=older:30d&type=investigation', floor)).toBe(
      '1 of at least 3 items, of the type investigation, older than 30 days.',
    );
    cleanup();
    expect(await total('/needs-you?range=older:30d', { unknown: ['campaign'] })).toBe(
      'At least 3 items, older than 30 days.',
    );
  });

  it('NEGATIVE CONTROL: an older server with no count of a type keeps the total of the window', async () => {
    expect(await total('/needs-you?range=older:30d', { counts_by_type: undefined })).toBe(
      '3 of 30 items, older than 30 days.',
    );
  });

  it('NEGATIVE CONTROL: a type at all time keeps the total of the queue', async () => {
    expect(await total('/needs-you?type=investigation', { window_total: null })).toBe('1 of 59 items, of the type investigation.');
  });
});
