// The order and the first reason of an open chat card (visual dogfood, HHC-24
// with decision D-16).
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

import { ApiError } from '../lib/api';
import { confirmChatAction, getChatAction, undoChatAction } from '../lib/chatActions';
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
/** The test ids of the parts, in the order of the page. */
const order = (ids: string[]) =>
  Array.from(screen.getByTestId('action-card').querySelectorAll<HTMLElement>('[data-testid]'))
    .map((e) => e.dataset.testid ?? '')
    .filter((id) => ids.includes(id));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(confirmChatAction).mockResolvedValue({ state: 'done', pressId: 9, done: 21, skipped: [], failed: [], results: [] });
});

describe('the order of an open card (HHC-24)', () => {
  it('puts the effect and the warning above the button, and the samples under it', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ writesSo: true, stakes: 'grid_write', warning: 'This writes to Security Onion. No undo exists.' }),
    );
    mount();
    await button();
    const ids = ['action-note-line', 'action-warning', 'action-press', 'action-window', 'action-sample', 'action-console'];
    expect(order(ids)).toEqual(ids);
  });
});

// A card can be taller than the panel. The reason of a refused press stood at the
// foot of the card, out of view (review 2 of lane df2-chat, finding 1).
describe('the place of the reason of a refused press', () => {
  it('stands under the button that was pressed, above the samples', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({}));
    vi.mocked(confirmChatAction).mockRejectedValue(new ApiError('The audit trail does not work.', 503, 'audit_stopped'));
    mount();
    fireEvent.click(await button());
    await screen.findByTestId('action-error');
    const ids = ['action-press', 'action-error', 'action-reason', 'action-window', 'action-sample'];
    expect(order(ids)).toEqual(ids);
  });

  it('stands under Undo on a finished card, above the samples', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ state: 'done', resultLine: 'Archived 21 investigations.', canUndo: true }),
    );
    vi.mocked(undoChatAction).mockRejectedValue(new ApiError('The audit trail does not work.', 503, 'audit_stopped'));
    mount();
    fireEvent.click(await screen.findByTestId('action-undo'));
    await screen.findByTestId('action-error');
    const ids = ['action-undo', 'action-error', 'action-samples'];
    expect(order(ids)).toEqual(ids);
  });
});

describe('the first reason of an Archive (D-16)', () => {
  it('starts empty when the set holds a true positive, and the press waits for a reason', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ truePositives: 6 }));
    mount();
    const press = await button();
    expect(reason().value).toBe('');
    expect(press.disabled).toBe(true);
    expect(press.title).toBe('Pick a reason to archive.');
    fireEvent.change(reason(), { target: { value: 'old_no_action' } });
    fireEvent.click(press);
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(vi.mocked(confirmChatAction).mock.calls[0][1]).toMatchObject({ reason: 'old_no_action' });
  });

  it('keeps the reason that the request named', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ truePositives: 6, reasonPick: 'old_no_action' }));
    mount();
    expect((await button()).disabled).toBe(false);
    expect(reason().value).toBe('old_no_action');
  });

  it.each([undefined, null, 0])('NEGATIVE CONTROL: starts on the first reason with the count %s', async (truePositives) => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ truePositives }));
    mount();
    expect((await button()).disabled).toBe(false);
    expect(reason().value).toBe('old_no_action');
    expect(screen.queryByRole('option', { name: 'Pick a reason' })).toBeNull();
  });
});
