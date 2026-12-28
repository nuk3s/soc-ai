// No chat card takes the reason Other with no words (leftover L-07).
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
  undoChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));

import { confirmChatAction, getChatAction } from '../lib/chatActions';
import { ActionProposalCard } from './ActionProposalCard';
import { makeCard } from './chatCardFixtures';

const mount = () =>
  render(
    <MemoryRouter>
      <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} />
    </MemoryRouter>,
  );
const button = async () => (await screen.findByTestId('action-press')) as HTMLButtonElement;
const reason = () => screen.getByTestId('action-reason') as HTMLSelectElement;

beforeEach(() => {
  vi.clearAllMocks();
});

describe('the reason Other needs words on each card (L-07)', () => {
  it.each([
    ['an Archive of investigations', { verb: 'archive' as const }],
    ['a Dismiss of campaigns', { verb: 'dismiss' as const, needsReason: true, itemType: 'campaign', sample: [] }],
    ['a Dismiss of leads', { verb: 'dismiss' as const, needsReason: true, itemType: 'lead', sample: [] }],
  ])('%s', async (_name, over) => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard(over));
    mount();
    const press = await button();
    fireEvent.change(reason(), { target: { value: 'other' } });
    expect(press.disabled).toBe(true);
    expect(press.title).toBe('Write the reason.');
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: '   ' } });
    expect(press.disabled).toBe(true);
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab noise' } });
    expect(press.disabled).toBe(false);
  });

  // The reason of a card that is not bulk stands in its parameters, so the
  // server states that the press needs words (review 1 of lane chat-cards).
  const lead = { action: 'lead.dismiss', label: 'Dismiss 1 lead', count: 1, verb: null, itemType: null, reasons: [] };

  it('a Dismiss of one lead that the server marks with needsNote', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ ...lead, needsNote: true }));
    vi.mocked(confirmChatAction).mockResolvedValue({ state: 'done', pressId: null, done: 1, skipped: [], failed: [], results: [] });
    mount();
    const press = await button();
    expect(press.disabled).toBe(true);
    expect(press.title).toBe('Write the reason.');
    expect(screen.queryByTestId('action-reason')).toBeNull();
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab host' } });
    expect(press.disabled).toBe(false);
    fireEvent.click(press);
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(confirmChatAction).toHaveBeenCalledWith(41, { token: 'tok-41', expected: 1, reason: '', note: 'Lab host' });
  });

  it('NEGATIVE CONTROL: a card with no mark asks for no words', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard(lead));
    mount();
    expect((await button()).disabled).toBe(false);
    expect(screen.queryByTestId('action-note')).toBeNull();
  });

  it('waits for the words of the lead reason Other', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        verb: 'dismiss',
        needsReason: true,
        itemType: null,
        sample: [],
        reasons: [{ value: 'handled_outside', label: 'Handled outside soc-ai' }],
        leadReasons: [{ value: 'other', label: 'Other' }],
      }),
    );
    mount();
    const press = await button();
    fireEvent.change(reason(), { target: { value: 'handled_outside' } });
    fireEvent.change(screen.getByTestId('action-lead-reason'), { target: { value: 'other' } });
    expect(press.disabled).toBe(true);
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab host' } });
    expect(press.disabled).toBe(false);
  });
});
