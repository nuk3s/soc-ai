// The header of Needs you (visual dogfood 2026-12-25): the words when only
// housekeeping waits (NY-21, decision D-28), the space between two sentences
// (obs-12), and the place of the links (NY-15).
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem, type NeedsYouItems } from '../lib/api';

const INV: NeedsYouItem = {
  type: 'investigation',
  id: 'run-1',
  title: 'ET SCAN Example probe',
  detail: 'The verdict needs more info.',
  since: '2026-11-14T08:00:00Z',
  href: '/investigation/run-1',
  verdict: 'needs_more_info',
  part: 'threat',
  ageGroup: 'older',
};
const ALERTS: NeedsYouItem = {
  type: 'alerts',
  id: 'alerts',
  title: 'Alert groups with no verdict',
  detail: '51 alert groups have no verdict in the last 7 days.',
  since: null,
  href: '/alerts?range=7d&verdict=untriaged',
  part: 'housekeeping',
  ageGroup: 'week',
  count: 51,
};
const counts = (over: Record<string, number>) => ({ campaign: 0, investigation: 0, lead: 0, rule: 0, alert_group: 0, ...over });

async function show(read: Partial<NeedsYouItems>, path = '/needs-you') {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0, unknown: [], ...read } as NeedsYouItems);
  render(
    <MemoryRouter initialEntries={[path]}>
      <NeedsYou />
    </MemoryRouter>,
  );
  return (await screen.findByTestId('needs-you-total')).textContent;
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(cleanup);

describe('the header with housekeeping only (NY-21, D-28)', () => {
  const only = { items: [ALERTS], total: 51, counts_by_type: counts({ alert_group: 51 }) };

  it('names the part, and states that no threat decision waits', async () => {
    expect(await show(only)).toBe('51 housekeeping decisions wait on you. No threat decision waits.');
  });

  it('does not say that no threat decision waits when soc-ai did not read a threat type', async () => {
    expect(await show({ ...only, unknown: ['campaign'] })).toBe('51 housekeeping decisions wait on you.');
    expect(screen.getByTestId('needs-you-unread')).toHaveTextContent('soc-ai could not read the campaigns.');
  });

  it('keeps the floor of a housekeeping type that soc-ai did not read', async () => {
    expect(await show({ ...only, unknown: ['rule'] })).toBe(
      'At least 51 housekeeping decisions wait on you. No threat decision waits.',
    );
  });

  it('NEGATIVE CONTROL: threat decisions alone keep the sentence of the total', async () => {
    expect(await show({ items: [INV], total: 1, counts_by_type: counts({ investigation: 1 }) })).toBe('1 decision waits on you.');
  });

  it('NEGATIVE CONTROL: an empty list and an older server keep the sentence of the total', async () => {
    expect(await show({ counts_by_type: counts({}) })).toBe('0 decisions wait on you.');
    cleanup();
    expect(await show({ items: [ALERTS], total: 51 })).toBe('51 decisions wait on you.');
  });
});

describe('the space between two sentences of the page (obs-12)', () => {
  it('separates the total, the sweeps and the unread types', async () => {
    const read = {
      items: [INV],
      total: 1,
      sweep_added: 1,
      unknown: ['alerts' as const],
      counts_by_type: counts({ investigation: 1 }),
    };
    for (const path of ['/needs-you', '/needs-you?type=investigation']) {
      await show(read, path);
      const sentence = screen.getByTestId('needs-you-total').closest('p')!.textContent!;
      expect(sentence).toContain(' In the last 24 hours,');
      expect(sentence).toContain(' soc-ai could not read the alert groups.');
      expect(sentence).not.toMatch(/\.[A-Za-z]/);
      cleanup();
    }
  });

  it('separates the empty sentence, the button of the filter and the time of the read', async () => {
    await show({}, '/needs-you?range=24h');
    expect(screen.getByTestId('needs-you-empty-read').parentElement!.textContent).toMatch(
      /^No item matches the filter\. Show every item Checked at /,
    );
    cleanup();
    await show({});
    expect(screen.getByTestId('needs-you-empty-read').parentElement!.textContent).toMatch(/^Nothing needs you\. Checked at /);
  });
});

describe('the links of the header (NY-15)', () => {
  it('stand in the title row, and the filter row holds the chips and the time filter only', async () => {
    await show({ items: [INV], total: 1 });
    const titleRow = screen.getByRole('heading', { level: 1, name: 'Needs you' }).parentElement!;
    expect(within(titleRow).getByRole('link', { name: 'How this flows' })).toBeInTheDocument();
    expect(within(titleRow).getByRole('button', { name: 'What the words mean' })).toBeInTheDocument();
    expect(screen.getByTestId('needs-you-filters').parentElement!.children).toHaveLength(2);
  });
});
