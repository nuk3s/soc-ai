// "Waits under 1 minute" stood above a bare time of 21 hours before, and the
// two times read as a contradiction (visual dogfood 2026-12-25, NY-08). Decision
// D-29: a waiting row names its time.
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';
import { rowTime } from '../lib/needsYouItems';
import { utcStamp, withLocalTime } from '../lib/timeRange';

const EVENT = new Date(Date.now() - 3 * 86_400_000).toISOString();

const item = (type: NeedsYouItem['type'], over: Partial<NeedsYouItem> = {}): NeedsYouItem => ({
  type,
  id: `${type}-1`,
  title: 'ET POLICY Example Client',
  detail: 'An example.',
  since: '2026-11-14T08:00:00Z',
  eventAt: EVENT,
  href: `/x/${type}`,
  verdict: type === 'rule' ? 'false_positive' : 'needs_more_info',
  ...over,
});

async function times(items: NeedsYouItem[]) {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length });
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <NeedsYou />
    </MemoryRouter>,
  );
  return (await screen.findAllByTestId('needs-you-item')).map((row) => within(row).getByTestId('needs-you-item-event'));
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(cleanup);

describe('the label of the time under the wait', () => {
  it.each<[NeedsYouItem['type'], string]>([
    ['investigation', 'Event'],
    ['rule', 'Newest event'],
    ['campaign', 'Last activity'],
  ])('names the time of a waiting row of the type %s, on the row and in the hover', async (type, label) => {
    const [time] = await times([item(type)]);
    expect(time.textContent).toBe(`${label} ${rowTime(EVENT)}`);
    expect(time).toHaveAttribute('title', withLocalTime(`${label} ${utcStamp(EVENT)}`));
  });

  it('NEGATIVE CONTROL: a row with no event time says so and has no label', async () => {
    for (const time of await times([item('investigation', { eventAt: null }), item('rule', { eventAt: null })])) {
      expect(time.textContent).toBe('Event time unknown');
    }
  });
});
