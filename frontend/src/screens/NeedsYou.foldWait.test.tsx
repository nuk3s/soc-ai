// The line of the investigations with the same result showed no wait, and each
// other row shows one (visual dogfood 2026-12-25, NY-24).
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), closeWithNoVerdict: vi.fn() };
});
import { closeWithNoVerdict, getNeedsYouCount, getNeedsYouItems, type NeedsYouItem } from '../lib/api';

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000 - 5_000).toISOString();
const inv = (n: number, since: string | null): NeedsYouItem => ({
  type: 'investigation',
  id: `run-${n}`,
  title: `ET SCAN Example ${n}`,
  detail: 'The verdict needs more info.',
  since,
  href: `/investigation/run-${n}`,
  verdict: 'needs_more_info',
  headline: 'The evidence does not show what the client did.',
  canCloseNoVerdict: true,
  part: 'threat',
  ageGroup: 'week',
});

async function fold(items: NeedsYouItem[]) {
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items, total: items.length });
  render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <NeedsYou />
    </MemoryRouter>,
  );
  return screen.findByTestId('needs-you-fold');
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: 'analyst closed this investigation with no verdict.' });
});
afterEach(cleanup);

describe('the wait of the line of equal results', () => {
  it('states the longest wait of its rows', async () => {
    const line = await fold([inv(1, ago(2)), inv(2, ago(14)), inv(3, ago(7)), inv(4, null)]);
    expect(within(line).getByTestId('needs-you-fold-wait')).toHaveTextContent(/^Longest wait 14 minutes$/);
  });

  // "Longest wait: under 1 minute" took two lines and broke before "minute".
  it('states a wait under one minute', async () => {
    const line = await fold([inv(1, ago(0)), inv(2, ago(0)), inv(3, ago(0))]);
    expect(within(line).getByTestId('needs-you-fold-wait')).toHaveTextContent(/^Longest wait Under 1 minute$/);
  });

  it('NEGATIVE CONTROL: a row that this tab decided does not count', async () => {
    const line = await fold([inv(1, ago(2)), inv(2, ago(14)), inv(3, ago(7))]);
    // The rows still stand in the list while the read lists them.
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    fireEvent.click(within(line).getByTestId('needs-you-fold-toggle'));
    const row = screen.getAllByTestId('needs-you-item').find((r) => r.id === 'queue-investigation-run-2')!;
    fireEvent.click(within(row).getByRole('button', { name: /^Close with no verdict/ }));
    const confirm = within(row).getByTestId('needs-you-item-close-confirm');
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: 'An old test of the owner.' } });
    await act(async () => {
      fireEvent.click(within(confirm).getByRole('button', { name: /^Close with no verdict/ }));
    });
    await waitFor(() =>
      expect(within(screen.getByTestId('needs-you-fold')).getByTestId('needs-you-fold-wait')).toHaveTextContent(
        /^Longest wait 7 minutes$/,
      ),
    );
  });

  it('NEGATIVE CONTROL: states nothing when no row holds a time', async () => {
    const line = await fold([inv(1, null), inv(2, null), inv(3, null)]);
    expect(within(line).queryByTestId('needs-you-fold-wait')).toBeNull();
  });
});
