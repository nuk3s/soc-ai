// The card tells the list when its first read ends (visual dogfood, HHC-23, for
// the scroll of the chat panel).
import { act, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatActionCard } from '../lib/chatActions';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
  undoChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));

import { getChatAction } from '../lib/chatActions';
import { ActionProposalCard } from './ActionProposalCard';
import { makeCard } from './chatCardFixtures';

const ui = (newestCardId?: number, onLoaded?: (card: ChatActionCard | null) => void) => (
  <MemoryRouter>
    <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} newestCardId={newestCardId} onLoaded={onLoaded} />
  </MemoryRouter>
);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getChatAction).mockResolvedValue(makeCard());
});

describe('the callback onLoaded (HHC-23)', () => {
  it('comes one time, with the card on the page, and not after a later read', async () => {
    const seen: boolean[] = [];
    const onLoaded = vi.fn(() => seen.push(screen.queryByTestId('action-press') != null));
    const { rerender } = render(ui(41, onLoaded));
    await waitFor(() => expect(onLoaded).toHaveBeenCalledTimes(1));
    expect(onLoaded).toHaveBeenCalledWith(expect.objectContaining({ id: 41, state: 'open' }));
    expect(seen).toEqual([true]);
    rerender(ui(42, onLoaded));
    await waitFor(() => expect(getChatAction).toHaveBeenCalledTimes(2));
    await act(async () => {});
    expect(onLoaded).toHaveBeenCalledTimes(1);
  });

  it('comes with null when the first read fails', async () => {
    vi.mocked(getChatAction).mockRejectedValue(new Error('Bad gateway'));
    const onLoaded = vi.fn();
    render(ui(41, onLoaded));
    await waitFor(() => expect(onLoaded).toHaveBeenCalledWith(null));
  });
});
