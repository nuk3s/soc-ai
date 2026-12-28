// Panel 1.6.2, M10: the page did not say why a campaign stands above a true
// positive with a confidence of 0.92. The reason stood in no text. One visible
// line above the rows states it when a campaign leads another item.
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';

const LINE = 'In each age group, a campaign comes first because one decision covers its investigations.';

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

describe('the reason why a campaign comes first', () => {
  it('stands above the rows and outside each fold', async () => {
    await show([CAMPAIGN, THREAT]);
    const line = screen.getByText(LINE);
    expect(line.closest('details')).toBeNull();
    const [first] = screen.getAllByTestId('needs-you-item');
    expect(line.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  // The line was the first line of the list, above the heading of the part
  // (visual dogfood 2026-12-25, NY-13).
  it('stands under the heading of the campaigns, one time, in the first age group that needs it', async () => {
    const older = (item: NeedsYouItem) => ({ ...item, id: `${item.id}-old`, ageGroup: 'older' as const });
    await show([CAMPAIGN, THREAT, older(CAMPAIGN), older(THREAT)]);
    const line = screen.getByText(LINE);
    const group = line.closest('section[data-group]')!;
    expect(group).toHaveAttribute('data-group', 'campaign');
    expect(line.closest('section[data-age]')).toHaveAttribute('data-age', 'week');
    const heading = group.querySelector('[data-testid=needs-you-group-heading]')!;
    expect(heading.compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByTestId('needs-you-list').textContent).toMatch(/^Threat decisions/);
    cleanup();
    // A campaign that stands alone in its age group needs no reason.
    await show([CAMPAIGN, older(CAMPAIGN), older(THREAT)]);
    expect(screen.getByText(LINE).closest('section[data-age]')).toHaveAttribute('data-age', 'older');
  });

  it.each<[string, NeedsYouItem[]]>([
    ['no campaign', [THREAT]],
    ['a campaign alone', [CAMPAIGN]],
    ['a campaign in another age group', [{ ...THREAT }, { ...CAMPAIGN, ageGroup: 'older' }]],
  ])('NEGATIVE CONTROL: is absent with %s', async (_name, items) => {
    await show(items);
    expect(screen.queryByText(LINE)).toBeNull();
  });
});
