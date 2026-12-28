// An open card reads again when a newer card comes (visual dogfood,
// hunts-hosts-chat:obs-4).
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
import { doneCard, makeCard } from './chatCardFixtures';

const ui = (newestCardId?: number) => (
  <MemoryRouter>
    <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} newestCardId={newestCardId} />
  </MemoryRouter>
);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getChatAction).mockResolvedValue(makeCard());
});

describe('a newer card in the thread (obs-4)', () => {
  it('makes an open card read again, and the state of the server removes its button', async () => {
    const { rerender } = render(ui(41));
    await screen.findByTestId('action-press');
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ state: 'superseded' }));
    rerender(ui(42));
    await waitFor(() =>
      expect(screen.getByTestId('action-state').textContent).toBe('A newer card replaced this card.'),
    );
    expect(screen.queryByTestId('action-press')).toBeNull();
    expect(getChatAction).toHaveBeenCalledTimes(2);
  });

  it('keeps the button of a card of the same answer, which the server holds open', async () => {
    const { rerender } = render(ui(41));
    await screen.findByTestId('action-press');
    rerender(ui(42));
    await waitFor(() => expect(getChatAction).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('action-press')).toBeTruthy();
  });

  it('takes the newer answer when the older read ends last', async () => {
    let first: (c: ChatActionCard) => void = () => {};
    vi.mocked(getChatAction).mockReturnValueOnce(new Promise((r) => (first = r)));
    const { rerender } = render(ui(41));
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ state: 'superseded' }));
    rerender(ui(42));
    await screen.findByTestId('action-state');
    await act(async () => first(makeCard()));
    expect(screen.queryByTestId('action-press')).toBeNull();
  });

  it('NEGATIVE CONTROL: a finished card and an unchanged id read one time', async () => {
    vi.mocked(getChatAction).mockResolvedValue(doneCard());
    const { rerender } = render(ui(41));
    await screen.findByTestId('action-undo');
    rerender(ui(42));
    rerender(ui(42));
    await act(async () => {});
    expect(getChatAction).toHaveBeenCalledTimes(1);
  });
});
