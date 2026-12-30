// The first read of the stored conversation (X-14), and the footer of an answer with a
// card (HHC2-12).
import { act, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
}));
vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
}));

import { getGeneralChat } from '../lib/api';
import { getChatAction } from '../lib/chatActions';
import { WithChat } from '../test/chatHarness';
import { GENERAL_STARTERS } from './AskPanel';
import { makeCard } from './chatCardFixtures';

let land: (t: ChatThread) => void;
let fail: (e: Error) => void;

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  vi.mocked(getGeneralChat).mockImplementation(
    () => new Promise((resolve, reject) => { land = resolve; fail = reject; }),
  );
});

const open = () => {
  render(
    <MemoryRouter initialEntries={['/alerts']}>
      <WithChat>
        <div />
      </WithChat>
    </MemoryRouter>,
  );
  fireEvent.click(screen.getAllByRole('button', { name: /^Ask soc-ai/ })[0]);
};
const question = () => screen.queryByRole('button', { name: GENERAL_STARTERS[0] });
const hint = () => screen.queryByText(/^Ask about your grid\. soc-ai answers here/);

describe('the suggested questions wait for the first read (X-14)', () => {
  it('shows no question and no hint before the read lands, and the box takes a question', () => {
    open();
    expect(screen.getByLabelText('Your question')).toHaveFocus();
    expect(question()).toBeNull();
    expect(hint()).toBeNull();
  });

  it('shows no question at any time when the read brings a conversation', async () => {
    open();
    await act(async () => land({ messages: [{ role: 'user', text: 'Hello' }], pending: false }));
    expect(screen.getByText('Hello')).toBeInTheDocument();
    expect(question()).toBeNull();
  });

  it('shows them for an empty conversation', async () => {
    open();
    await act(async () => land({ messages: [], pending: false }));
    expect(question()).toBeEnabled();
    expect(hint()).not.toBeNull();
  });

  it('shows them after a failed read', async () => {
    open();
    await act(async () => fail(new Error('down')));
    expect(question()).toBeEnabled();
    expect(hint()).not.toBeNull();
  });
});

it('an answer with a card keeps the change in its footer (HHC2-12)', async () => {
  vi.mocked(getChatAction).mockResolvedValue(makeCard({ id: 1 }));
  open();
  await act(async () =>
    land({
      messages: [
        { role: 'assistant', text: 'Read the card.', tools: 'propose_bulk', actions: [{ id: 1, token: 'tok-1' }] },
      ],
      pending: false,
    }),
  );
  expect(await screen.findByTestId('action-card')).toBeInTheDocument();
  expect(screen.getByText('Tools used: 1 proposed change')).toBeInTheDocument();
});
