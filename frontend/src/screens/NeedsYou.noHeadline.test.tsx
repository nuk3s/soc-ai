// The server sends no headline when no sentence of the reason is left. The row
// then leads with the rule name (visual dogfood 2026-12-25, NY-01).
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn().mockRejectedValue(new Error('not read')) };
});
import { getNeedsYouItems, type NeedsYouItem } from '../lib/api';

const RULE_NAME = 'ET WEB_SERVER Example WAR Upload';
const INV: NeedsYouItem = {
  type: 'investigation',
  id: 'run-1',
  title: RULE_NAME,
  detail: 'The verdict needs more info.',
  since: '2026-11-14T08:00:00Z',
  href: '/investigation/run-1',
  verdict: 'needs_more_info',
};

async function show(headline: string | null) {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...INV, headline }], total: 1 });
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <NeedsYou />
    </MemoryRouter>,
  );
  return (await screen.findAllByTestId('needs-you-item'))[0];
}
afterEach(cleanup);

describe('a row with no headline', () => {
  it.each([null, ''])('leads with the rule name, one time (%j)', async (headline) => {
    const row = await show(headline);
    const [first] = within(row).getAllByRole('link');
    expect(first).toHaveTextContent(RULE_NAME);
    expect(first).toHaveAttribute('href', INV.href);
    expect(within(row).getAllByText(RULE_NAME)).toHaveLength(1);
  });

  it('a row with a headline leads with the rule too, and states the headline under it (P-07)', async () => {
    const row = await show('The host read one page.');
    expect(within(row).getAllByRole('link')[0]).toHaveTextContent(RULE_NAME);
    expect(within(row).getByTestId('needs-you-item-reason')).toHaveTextContent('Why: The host read one page.');
  });
});
