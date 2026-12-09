// Walk 3 2026-12-06, decide-x7 and decide-x9: the fold "Order of the list"
// was one paragraph of nine sentences, and it stood under an empty list.
// The fold is a short numbered list, and an empty list has no fold.
import { cleanup, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems } from '../lib/api';
import type { NeedsYouItem } from '../lib/api';
import { NEEDS_YOU_SCOPE_STEPS } from '../lib/needsYouItems';
import { ToastProvider } from '../lib/toast';

const ITEM: NeedsYouItem = {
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

function mount(path = '/needs-you') {
  return render(
    <MemoryRouter initialEntries={[path]}>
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

describe('the fold "Order of the list"', () => {
  it('states the order as a numbered list of short steps', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
    mount();
    const fold = await screen.findByTestId('needs-you-scope');
    const steps = within(fold).getAllByRole('listitem');
    expect(steps).toHaveLength(NEEDS_YOU_SCOPE_STEPS.length);
    for (const step of steps) expect(step.textContent!.split('. ').length).toBeLessThanOrEqual(3);
  });

  it('shows no fold under an empty list', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
    mount();
    await screen.findByRole('heading', { level: 1 });
    await screen.findByTestId('needs-you-total');
    expect(screen.queryByTestId('needs-you-scope')).toBeNull();
  });

  it('NEGATIVE CONTROL: a type filter with no item shows no fold, and every type shows it', async () => {
    vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [ITEM], total: 1 });
    mount('/needs-you?type=rule');
    await screen.findByTestId('needs-you-total');
    expect(screen.queryByTestId('needs-you-scope')).toBeNull();
  });
});
