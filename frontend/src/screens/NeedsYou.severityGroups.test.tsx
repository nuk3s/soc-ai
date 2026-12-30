// Plan 1.7.0-rc2, P-05: the threat decisions stand under their severity, the
// worst first. A campaign came first before (panel 1.6.2, M10), and a High true
// positive stood below the first screen. The leads come last. The page keeps
// the order of the server inside each group.
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { NEEDS_YOU_LIMIT, NEEDS_YOU_ORDER } from '../lib/needsYouItems';
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';

const CAMPAIGN: NeedsYouItem = {
  type: 'campaign',
  id: '7',
  title: 'actor-a against web-1',
  detail: 'Two investigations.',
  since: '2026-11-14T08:00:00Z',
  href: '/campaigns/7',
  stage: 'attempt',
  verdict: 'true_positive',
  part: 'threat',
  ageGroup: 'week',
};
const THREAT: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'The verdict waits.',
  since: '2026-11-14T08:00:00Z',
  href: '/investigation/run-tp',
  verdict: 'true_positive',
  confidence: 0.92,
  part: 'threat',
  ageGroup: 'week',
};

async function show(items: NeedsYouItem[], path = '/needs-you') {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length });
  render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
  await screen.findAllByTestId('needs-you-item');
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(cleanup);

const of = (base: NeedsYouItem, id: string, severity: NeedsYouItem['severity'], over: Partial<NeedsYouItem> = {}) => ({
  ...base,
  id,
  title: `${id} title`,
  severity,
  ...over,
});
const LEAD: NeedsYouItem = {
  type: 'lead',
  id: '4',
  title: 'Lead 4 on ws-13',
  detail: 'The lead waits.',
  since: '2026-11-14T08:00:00Z',
  href: '/leads/4',
  part: 'threat',
  ageGroup: 'week',
};
const headings = (root = document.body) =>
  within(root).getAllByTestId('needs-you-group-heading').map((h) => h.textContent);
const ids = () => screen.getAllByTestId('needs-you-item').map((r) => r.id.replace(/^queue-/, ''));

describe('the severity groups of the threat decisions (P-05)', () => {
  // The order of the server.
  const LIST = [
    of(THREAT, 'crit', 'critical'),
    of(THREAT, 'high-tp', 'high'),
    of(CAMPAIGN, '7', 'high'),
    of(THREAT, 'high-nmi', 'high', { verdict: 'needs_more_info' }),
    of(CAMPAIGN, '8', 'medium'),
    of(THREAT, 'low', 'low'),
    of(THREAT, 'info', 'info'),
    of(THREAT, 'none', null),
    LEAD,
  ];

  it('heads each severity with its count, the worst first, and the leads last', async () => {
    await show(LIST);
    expect(headings()).toEqual(['Critical · 1', 'High · 3', 'Medium · 1', 'Low · 1', 'Info · 1', 'No severity · 1', 'Leads · 1']);
  });

  it('keeps the order of the server inside a severity: a campaign takes the place of its severity', async () => {
    await show(LIST);
    expect(ids().slice(0, 5)).toEqual([
      'investigation-crit',
      'investigation-high-tp',
      'campaign-7',
      'investigation-high-nmi',
      'campaign-8',
    ]);
    // No line says why a campaign comes first.
    expect(document.body.textContent).not.toMatch(/campaign comes first/);
    expect(screen.getByTestId('needs-you-order')).toHaveTextContent(NEEDS_YOU_ORDER);
  });

  it('keeps the two age groups, each with its own severities', async () => {
    await show([of(THREAT, 'a', 'low'), of(THREAT, 'b', 'high', { ageGroup: 'older' }), of(THREAT, 'c', 'low', { ageGroup: 'older' })]);
    expect(headings(screen.getByRole('region', { name: 'This week' }))).toEqual(['Low · 1']);
    expect(headings(screen.getByRole('region', { name: 'Older' }))).toEqual(['High · 1', 'Low · 1']);
  });

  it('marks the count of the last group of a list that the server cut', async () => {
    const many = Array.from({ length: NEEDS_YOU_LIMIT - 1 }, (_, i) => of(THREAT, `m${i}`, 'medium'));
    await show([of(THREAT, 'h', 'high'), ...many]);
    expect(headings()).toEqual(['High · 1', `Medium · ${NEEDS_YOU_LIMIT - 1}+`]);
  });

  it('folds equal results inside one severity only', async () => {
    const same = (id: string, severity: NeedsYouItem['severity']) =>
      of(THREAT, id, severity, { verdict: 'needs_more_info', headline: 'The source sent one request.' });
    await show([same('a', 'high'), same('b', 'high'), same('c', 'high'), same('d', 'low'), same('e', 'low')]);
    const fold = screen.getByTestId('needs-you-fold');
    expect(fold).toHaveTextContent('3 investigations with the same result');
    expect(fold.closest('section[data-group]')).toHaveAttribute('data-group', 'high');
  });
});
