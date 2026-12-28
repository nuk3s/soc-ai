// The focus after a press on a chat card (visual dogfood, HHC-49). The pressed
// button leaves the page, and the browser then drops the focus on the body.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../lib/api';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
  undoChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));

import { confirmChatAction, discardChatAction, getChatAction, undoChatAction } from '../lib/chatActions';
import type { ChatActionPress } from '../lib/chatActions';
import { ActionProposalCard, CARD_POLL_MS } from './ActionProposalCard';
import { doneCard, makeCard, makePress, undoneCard } from './chatCardFixtures';

const ANSWER: ChatActionPress = { state: 'done', pressId: 9, done: 21, skipped: [], failed: [], results: [] };
const mount = () =>
  render(
    <MemoryRouter>
      <input aria-label="Your question" />
      <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} />
    </MemoryRouter>,
  );
/** Press with the focus on the button, as the keyboard does. */
async function pressOn(testId: string): Promise<void> {
  const button = await screen.findByTestId(testId);
  button.focus();
  fireEvent.click(button);
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getChatAction).mockResolvedValue(makeCard());
  vi.mocked(confirmChatAction).mockResolvedValue(ANSWER);
  vi.mocked(undoChatAction).mockResolvedValue(ANSWER);
});

describe('the focus after a press (HHC-49)', () => {
  it('goes to the card at the press, and to the result line at its end, never to Undo', async () => {
    let answer: (a: ChatActionPress) => void = () => {};
    vi.mocked(confirmChatAction).mockReturnValue(new Promise((r) => (answer = r)));
    mount();
    await screen.findByTestId('action-press');
    vi.mocked(getChatAction).mockResolvedValue(doneCard());
    await pressOn('action-press');
    expect(document.activeElement).toBe(screen.getByTestId('action-card'));
    answer(ANSWER);
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('action-result')));
    expect(screen.getByTestId('action-undo')).not.toBe(document.activeElement);
  });

  it('goes to the line of the undo after an Undo', async () => {
    vi.mocked(getChatAction).mockResolvedValueOnce(doneCard()).mockResolvedValue(undoneCard());
    mount();
    await pressOn('action-undo');
    expect(document.activeElement).toBe(screen.getByTestId('action-card'));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('action-undo-line')));
  });

  it('goes to the line of the discard after a Discard', async () => {
    vi.mocked(discardChatAction).mockResolvedValue(makeCard({ state: 'discarded' }));
    mount();
    await pressOn('action-discard');
    expect(document.activeElement).toBe(screen.getByTestId('action-card'));
    await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('action-state')));
  });

  it('waits on the card for the end of a press that works on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      vi.mocked(confirmChatAction).mockResolvedValue({ ...ANSWER, state: 'running' });
      vi.mocked(getChatAction)
        .mockResolvedValueOnce(makeCard())
        .mockResolvedValueOnce(makeCard({ state: 'claimed', result: { press: makePress({ state: 'running', done: 1 }) } }))
        .mockResolvedValue(doneCard());
      mount();
      await pressOn('action-press');
      await screen.findByTestId('action-stop');
      expect(document.activeElement).toBe(screen.getByTestId('action-card'));
      vi.advanceTimersByTime(CARD_POLL_MS + 10);
      await waitFor(() => expect(document.activeElement).toBe(screen.getByTestId('action-result')));
      expect(screen.getByTestId('action-result').textContent).toBe('Archived 21 investigations.');
    } finally {
      vi.useRealTimers();
    }
  });

  it('stays on the card after a refusal, so Enter sends no second press', async () => {
    vi.mocked(confirmChatAction).mockRejectedValue(new ApiError('Press again.', 503, 'audit_stopped'));
    mount();
    await pressOn('action-press');
    await screen.findByRole('alert');
    expect(document.activeElement).toBe(screen.getByTestId('action-card'));
  });

  it('NEGATIVE CONTROL: leaves a focus that the analyst moved to the input', async () => {
    let answer: (a: ChatActionPress) => void = () => {};
    vi.mocked(confirmChatAction).mockReturnValue(new Promise((r) => (answer = r)));
    mount();
    await screen.findByTestId('action-press');
    vi.mocked(getChatAction).mockResolvedValue(doneCard());
    await pressOn('action-press');
    screen.getByLabelText('Your question').focus();
    answer(ANSWER);
    await screen.findByTestId('action-undo');
    expect(document.activeElement).toBe(screen.getByLabelText('Your question'));
  });

  it('NEGATIVE CONTROL: the first read of a finished card takes no focus', async () => {
    vi.mocked(getChatAction).mockResolvedValue(doneCard());
    mount();
    await screen.findByTestId('action-undo');
    expect(document.activeElement).toBe(document.body);
  });
});
