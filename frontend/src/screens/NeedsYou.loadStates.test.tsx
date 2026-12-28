// Walk 3 2026-12-06, decide-x8 and decide-x9: the filter line of Needs you
// came after the list read, so the list moved down 37 px when it landed. On
// a failed read the count sentence stayed a loading bar. The empty list
// stated no time of the read.
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems } from '../lib/api';
import { ToastProvider } from '../lib/toast';

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
});

afterEach(() => {
  cleanup();
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
});

describe('the load states of Needs you', () => {
  it('shows the filter line while the list loads, so the list does not move when it lands', async () => {
    vi.mocked(getNeedsYouItems).mockReturnValue(new Promise(() => {}));
    mount();
    expect(await screen.findByTestId('needs-you-filters')).toBeInTheDocument();
    expect(screen.getAllByRole('img', { name: 'counting' }).length).toBeGreaterThan(0);
    // The link to the fold of the session receipts waits for the list read.
    expect(screen.queryByTestId('needs-you-decided-link')).toBeNull();
  });

  it('shows no loading bar for the count after a failed read', async () => {
    vi.mocked(getNeedsYouItems).mockRejectedValue(new Error('503'));
    mount();
    await screen.findByText('Could not load what needs you');
    expect(screen.queryByRole('img', { name: 'counting' })).toBeNull();
    // NEGATIVE CONTROL: a failed read has no filter line over the error.
    expect(screen.queryByTestId('needs-you-filters')).toBeNull();
  });

  it('states the time of the read in UTC on an empty list', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
    expect(await screen.findByTestId('needs-you-empty-read')).toHaveTextContent(
      /^Checked at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\.$/,
    );
  });
});
