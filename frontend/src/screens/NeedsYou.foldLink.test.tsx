// Walk 3 2026-12-06, decide-x1: after a reload the receipt of a decision
// sits in the closed fold "Decided from this list" at the end of the list,
// about 1,700 px down. Two cold reviewers missed the fold. A link above the
// list now names the count of the fold and opens it.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou, decidedFoldLinkWords } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn(), undoHandled: vi.fn() };
});
import { ApiError, getNeedsYouCount, getNeedsYouItems, undoHandled } from '../lib/api';
import type { NeedsYouItem } from '../lib/api';
import { claimReceipts, writeReceipts, type StoredReceipt } from '../lib/sessionReceipts';
import { ToastProvider } from '../lib/toast';
import { onRow } from '../test/rowNames';

const STORED: StoredReceipt = {
  key: 'investigation:run-tp',
  row: 'investigation:run-tp',
  headline: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  sentence: 'casey marked this investigation as handled at 2026-11-23 08:37 UTC.',
  at: new Date().toISOString(),
  undo: { kind: 'handled', id: 'run-tp' },
};

const LISTED: NeedsYouItem = {
  type: 'investigation',
  id: 'run-tp',
  title: 'ET EXPLOIT Example Upload Request',
  detail: 'The verdict waits.',
  since: '2026-08-12T10:00:00Z',
  href: '/investigation/run-tp',
  stage: null,
  verdict: 'true_positive',
  part: 'threat',
  ageGroup: 'older',
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

const scroll = vi.fn();

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  Element.prototype.scrollIntoView = scroll;
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  claimReceipts('casey');
  writeReceipts([STORED]);
});

afterEach(() => {
  cleanup();
  scroll.mockReset();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(undoHandled).mockReset();
});

describe('the link to the fold of the session receipts', () => {
  it('names the count of the fold and opens the fold at the press', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
    const link = await screen.findByTestId('needs-you-decided-link');
    expect(link).toHaveTextContent(decidedFoldLinkWords(1));
    expect(link).toHaveTextContent('1 decided from this list');
    const fold = screen.getByTestId('needs-you-decided') as HTMLDetailsElement;
    expect(fold.open).toBe(false);
    fireEvent.click(link);
    expect(fold.open).toBe(true);
    expect(scroll).toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: no link when the list shows the row of the receipt', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [LISTED], total: 1 });
    mount();
    await screen.findByTestId('needs-you-item');
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    expect(screen.queryByTestId('needs-you-decided-link')).toBeNull();
  });

  // Pre-deploy review 2: a refused undo in the fold ends the stored receipt,
  // and the fold keeps the row with the refusal. The link counted the stored
  // receipts only, so it went while the fold still named one row.
  it('keeps the count of the fold after the server refuses an undo of the fold', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    vi.mocked(undoHandled).mockRejectedValue(new ApiError('This investigation is not handled.', 409));
    mount();
    const fold = await screen.findByTestId('needs-you-decided');
    fireEvent.click(within(fold).getByRole('button', { name: onRow('Put back in Needs you') }));
    expect(await within(fold).findByRole('alert')).toHaveTextContent('This investigation is not handled.');
    expect(within(fold).getAllByTestId('needs-you-decided-item')).toHaveLength(1);
    expect(fold.querySelector('summary')).toHaveTextContent('Decided from this list · 1');
    await waitFor(() => expect(screen.getByTestId('needs-you-decided-link')).toHaveTextContent('1 decided from this list'));
  });

  it('NEGATIVE CONTROL: a put back that the server stores takes the row out of the link count', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    vi.mocked(undoHandled).mockResolvedValue(undefined as never);
    mount();
    const fold = await screen.findByTestId('needs-you-decided');
    fireEvent.click(within(fold).getByRole('button', { name: onRow('Put back in Needs you') }));
    await waitFor(() => expect(undoHandled).toHaveBeenCalledWith('run-tp'));
    await waitFor(() => expect(screen.queryByTestId('needs-you-decided-link')).toBeNull());
    expect(screen.queryByTestId('needs-you-decided-item')).toBeNull();
  });
});
