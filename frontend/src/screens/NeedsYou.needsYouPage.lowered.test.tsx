// Second visual dogfood of 2026-12-27 (lane needs-you-page). Five rows led with
// "The evidence does not support the answer of the model" and named no rule
// (NY2-01). A decided row with that sentence named no rule and no machine
// (NY2-07).
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), closeWithNoVerdict: vi.fn(), getInvestigation: vi.fn() };
});
import { closeWithNoVerdict, getInvestigation, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';
import { LOWERED_LINE } from '../lib/needsYouItems';
import { readReceipts, writeReceipts } from '../lib/sessionReceipts';
import { ToastProvider } from '../lib/toast';
import type { Investigation } from '../lib/types';

const RULE = 'ET WEB_SERVER Example Upload';

const row = (id: string, headline: string, over: Partial<NeedsYouItem> = {}): NeedsYouItem => ({
  type: 'investigation',
  id,
  title: RULE,
  detail: 'The verdict needs more info.',
  since: '2026-08-12T10:00:00Z',
  href: `/investigation/${id}`,
  stage: null,
  verdict: 'needs_more_info',
  headline,
  machines: [
    { name: 'web-1', address: '192.0.2.10' },
    { name: null, address: '192.0.2.20' },
  ],
  machinesMore: 0,
  machinesDirected: true,
  part: 'threat',
  ageGroup: 'week',
  ...over,
});

const mount = () =>
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});
afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
});

describe('a row whose verdict a check of soc-ai lowered', () => {
  it.each([
    LOWERED_LINE,
    `${LOWERED_LINE}.`,
    `Before ana set the verdict, soc-ai wrote: ${LOWERED_LINE}.`,
  ])('leads with the rule, and states the sentence under it: %s', async (headline) => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [row('low', headline)], total: 1 });
    mount();
    const item = await screen.findByTestId('needs-you-item');
    expect(within(item).getByRole('link', { name: RULE })).toHaveAttribute('href', '/investigation/low');
    expect(within(item).getByTestId('needs-you-item-title').querySelector('a')).toHaveTextContent(RULE);
    // The sentence stands one time, in the second line, and the rule too.
    const second = within(item).getByTestId('row-line-2');
    expect(second).toHaveTextContent(LOWERED_LINE);
    expect(second).not.toHaveTextContent(RULE);
    expect(within(item).getAllByText(new RegExp(LOWERED_LINE))).toHaveLength(1);
  });

  it('a sentence about the alert stands under the rule too (P-07)', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [row('fact', 'The server stored the file.')], total: 1 });
    mount();
    const item = await screen.findByTestId('needs-you-item');
    expect(within(item).getByRole('link', { name: RULE })).toBeInTheDocument();
    expect(within(item).getByTestId('row-line-2')).toHaveTextContent('Why: The server stored the file.');
  });
});

describe('a decided row of the fold', () => {
  const open = async () => {
    const fold = await screen.findByTestId('needs-you-decided');
    fireEvent.click(fold.querySelector('summary')!);
    return within(fold).getByTestId('needs-you-decided-item');
  };
  const SENTENCE = 'casey closed this item with no verdict at 2026-12-27 08:39 UTC.';
  /** Close the one row of the list, then load the page again with an empty list. */
  const closeAndReload = async (item: NeedsYouItem) => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ line: SENTENCE } as never);
    vi.mocked(getInvestigation).mockResolvedValue({ id: item.id, canPutBack: true } as unknown as Investigation);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [{ ...item, canCloseNoVerdict: true }], total: 1 });
    mount();
    fireEvent.click(await screen.findByTestId('needs-you-item-close'));
    const form = await screen.findByTestId('needs-you-item-close-confirm');
    fireEvent.change(within(form).getByLabelText('Reason'), { target: { value: 'Known test.' } });
    fireEvent.click(within(form).getByRole('button', { name: /^Close with no verdict/ }));
    await waitFor(() => expect(readReceipts()).toHaveLength(1));
    cleanup();
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
  };

  it('names the rule and the machines of a lowered row', async () => {
    await closeAndReload(row('low', LOWERED_LINE));
    const item = await open();
    expect(within(item).getByRole('link', { name: RULE })).toHaveAttribute('href', '/investigation/low');
    expect(within(item).getAllByTestId('needs-you-machine').map((m) => m.textContent)).toEqual([
      'web-1 192.0.2.10',
      '192.0.2.20',
    ]);
    expect(within(item).getByTestId('needs-you-item-machines')).toHaveAttribute('data-directed', 'true');
  });

  it('names the rule under a headline that states a fact', async () => {
    await closeAndReload(row('fact', 'The server stored the file.'));
    const item = await open();
    expect(within(item).getByRole('link', { name: 'The server stored the file.' })).toBeInTheDocument();
    expect(within(item).getByTestId('needs-you-decided-title')).toHaveTextContent(RULE);
  });

  // The store of an older console: the headline is the sentence, and the place
  // holds no machine.
  it('names the rule of a receipt of an older console, and claims no machine', async () => {
    const old = row('low', LOWERED_LINE);
    const { type, id, title, detail, since, href, stage } = old;
    writeReceipts([
      {
        key: 'investigation:low',
        row: 'investigation:low',
        headline: LOWERED_LINE,
        href,
        sentence: SENTENCE,
        at: new Date().toISOString(),
        undo: null,
        place: { type, id, title, detail, since, href, stage },
      },
    ]);
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
    const item = await open();
    expect(within(item).getByTestId('needs-you-decided-title')).toHaveTextContent(new RegExp(`^${RULE}$`));
    expect(within(item).queryByTestId('needs-you-item-machines')).toBeNull();
  });
});
