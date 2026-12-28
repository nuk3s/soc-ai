// The card that arrives (HHC-23): the thread scrolls to it when its first read ends.
// jsdom has no layout, so each test gives the boxes. tests/browser/test_p162_chat_panel.py
// measures the real panel.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';
import type { ChatActionCard } from '../lib/chatActions';
import type { ChatMessage } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
}));
vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));

import { getGeneralChat, postGeneralChat } from '../lib/api';
import { discardChatAction, getChatAction } from '../lib/chatActions';
import { WithChat } from '../test/chatHarness';
import { makeCard } from './chatCardFixtures';

const VIEW = 600;
/** The top of each card in the thread, and its height. */
let place: Record<number, { top: number; height: number }> = {};
let scrollTo: ReturnType<typeof vi.fn>;
let answers: Record<number, (card: ChatActionCard) => void> = {};

const say = (ids: number[], text = 'Read the card.'): ChatMessage => ({
  role: 'assistant',
  text,
  actions: ids.map((id) => ({ id, token: `tok-${id}` })),
});
const thread = (...messages: ChatMessage[]): ChatThread => ({ messages, pending: false });

const load = async (id: number, over: Partial<ChatActionCard> = {}) => {
  await waitFor(() => expect(answers[id]).toBeDefined());
  scrollTo.mockClear();
  await act(async () => answers[id](makeCard({ id, ...over })));
};
const log = () => screen.getByRole('log');

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  answers = {};
  place = {};
  vi.mocked(getChatAction).mockImplementation(
    (id) => new Promise((resolve) => { answers[id] = resolve; }),
  );
  scrollTo = vi.fn();
  Object.defineProperty(HTMLElement.prototype, 'scrollTo', { configurable: true, value: scrollTo });
  vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(VIEW);
  vi.spyOn(HTMLElement.prototype, 'scrollHeight', 'get').mockReturnValue(2000);
  vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
    const id = Number(this.dataset.chatCard);
    const at = place[id] ?? { top: 0, height: 0 };
    return { top: at.top, height: at.height, bottom: at.top + at.height } as DOMRect;
  });
});
afterEach(() => vi.restoreAllMocks());

const show = async (t: ChatThread) => {
  vi.mocked(getGeneralChat).mockResolvedValue(t);
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <WithChat>
        <div />
      </WithChat>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getAllByRole('button', { name: /^Ask soc-ai/ })[0]);
  await screen.findAllByTestId('chat-action-cards');
  // The scroll of the new messages comes first. It resets the place of the reader.
  await waitFor(() => expect(scrollTo).toHaveBeenCalled());
};

describe('the scroll to a card that arrives (HHC-23)', () => {
  it('shows the whole card when it fits', async () => {
    place = { 1: { top: 900, height: 300 } };
    await show(thread(say([1])));
    await load(1);
    // The end of the card, with a gap of 16 px, is the end of the view.
    expect(scrollTo).toHaveBeenCalledTimes(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: 900 + 300 + 16 - VIEW });
  });

  it('shows the top of a card that does not fit', async () => {
    place = { 1: { top: 900, height: 700 } };
    await show(thread(say([1])));
    await load(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: 900 - 16 });
  });

  it('goes to the last card of the answer, whatever read ends last', async () => {
    place = { 1: { top: 300, height: 200 }, 2: { top: 900, height: 300 } };
    await show(thread(say([1, 2])));
    await load(2);
    await load(1);
    expect(scrollTo.mock.calls[0][0]).toMatchObject({ top: 900 + 300 + 16 - VIEW });
  });

  it('does not scroll for an earlier answer, a finished card or an expired card', async () => {
    place = { 1: { top: 100, height: 200 }, 2: { top: 900, height: 200 }, 3: { top: 1200, height: 200 } };
    await show(thread(say([1], 'First.'), say([2, 3], 'Last.')));
    await load(1);
    expect(scrollTo).not.toHaveBeenCalled();
    await load(2, { state: 'discarded' });
    expect(scrollTo).not.toHaveBeenCalled();
    await load(3, { expiresAt: '2026-01-01T00:00:00Z' });
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('does not scroll when the reader scrolled up', async () => {
    place = { 1: { top: 900, height: 300 } };
    await show(thread(say([1])));
    log().scrollTop = 1400;
    fireEvent.scroll(log());
    log().scrollTop = 500;
    fireEvent.scroll(log());
    await load(1);
    expect(scrollTo).not.toHaveBeenCalled();
  });

  it('scrolls again after the reader came back to the end', async () => {
    place = { 1: { top: 900, height: 300 } };
    await show(thread(say([1])));
    for (const top of [1400, 500, 1400]) {
      log().scrollTop = top;
      fireEvent.scroll(log());
    }
    await load(1);
    expect(scrollTo).toHaveBeenCalledTimes(1);
  });

  it('does not scroll on a later read of the card', async () => {
    place = { 1: { top: 900, height: 300 } };
    await show(thread(say([1])));
    await load(1);
    scrollTo.mockClear();
    vi.mocked(discardChatAction).mockResolvedValue(makeCard({ id: 1, state: 'discarded' }));
    fireEvent.click(screen.getByTestId('action-discard'));
    await screen.findByText('The card was discarded. Nothing changed.');
    expect(scrollTo).not.toHaveBeenCalled();
  });
});

describe('the newest card of the thread (obs-4)', () => {
  it('makes an open card read again when a later answer brings a card', async () => {
    await show(thread(say([1], 'First.')));
    await load(1);
    expect(getChatAction).toHaveBeenCalledTimes(1);
    vi.mocked(getChatAction).mockImplementation(async (id) =>
      makeCard({ id, state: id === 1 ? 'superseded' : 'open' }),
    );
    vi.mocked(postGeneralChat).mockResolvedValue(
      thread(say([1], 'First.'), { role: 'user', text: 'Again' }, say([2], 'Second.')),
    );
    const box = screen.getByLabelText('Your question');
    fireEvent.change(box, { target: { value: 'Again' } });
    fireEvent.keyDown(box, { key: 'Enter' });
    expect(await screen.findByText('A newer card replaced this card.')).toBeInTheDocument();
    expect(screen.getAllByTestId('action-press')).toHaveLength(1);
  });
});
