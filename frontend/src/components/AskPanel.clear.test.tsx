// Clear conversation asks one time in place (HHC-47), and the focus goes to the
// question box after a quick question and after the delete (obs-10).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
  clearGeneralChat: vi.fn(),
  getHostChat: vi.fn(),
  clearHostChat: vi.fn(),
  getLeadChat: vi.fn(),
  clearLeadChat: vi.fn(),
}));

import {
  clearGeneralChat,
  clearHostChat,
  clearLeadChat,
  getGeneralChat,
  getHostChat,
  getLeadChat,
  postGeneralChat,
} from '../lib/api';
import { ScopedPage, WithChat } from '../test/chatHarness';
import { AskSocAiCard } from './AskPanel';

const HOST = '192.0.2.10';
const EMPTY: ChatThread = { messages: [], pending: false };
const FULL: ChatThread = {
  messages: [
    { role: 'user', text: 'A question' },
    { role: 'assistant', text: 'An answer.' },
  ],
  pending: false,
};

function App({ at }: { at: string }) {
  return (
    <MemoryRouter initialEntries={[at]}>
      <WithChat>
        <Routes>
          <Route path="/alerts" element={<div />} />
          <Route path="/dashboard" element={<AskSocAiCard />} />
          <Route path="/hosts/:ip" element={<ScopedPage scope={{ kind: 'host', id: HOST, name: 'web-01' }} />} />
          <Route path="/leads/:id" element={<ScopedPage scope={{ kind: 'lead', id: '12', name: 'Lead 12' }} />} />
        </Routes>
      </WithChat>
    </MemoryRouter>
  );
}

const show = (at = '/alerts') => {
  render(<App at={at} />);
  fireEvent.click(screen.getAllByRole('button', { name: /^Ask soc-ai/ })[0]);
};
const clearButton = () => screen.getByRole('button', { name: 'Clear conversation' });
const box = () => screen.getByLabelText('Your question');
const confirm = () => screen.queryByTestId('ask-clear-confirm');

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  for (const get of [getGeneralChat, getHostChat, getLeadChat]) vi.mocked(get).mockResolvedValue(FULL);
  for (const clear of [clearGeneralChat, clearHostChat, clearLeadChat]) vi.mocked(clear).mockResolvedValue(EMPTY);
  vi.mocked(postGeneralChat).mockResolvedValue({ messages: [], pending: true });
});

describe('Clear conversation (HHC-47)', () => {
  it('asks before the delete, with the focus on Cancel', async () => {
    show();
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    expect(clearGeneralChat).not.toHaveBeenCalled();
    expect(confirm()).toHaveTextContent(
      'This deletes the messages and the cards of this conversation. No undo exists.',
    );
    expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
    // One button has the name: the button of the header waits.
    expect(screen.getAllByRole('button', { name: 'Clear conversation' })).toHaveLength(1);
  });

  it.each([
    ['host', `/hosts/${HOST}`],
    ['lead', '/leads/12'],
  ])('states that all analysts share the thread of a %s', async (_kind, at) => {
    show(at);
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    expect(confirm()).toHaveTextContent(
      'All analysts share this conversation. This deletes its messages and its cards. No undo exists.',
    );
  });

  it.each(['Cancel', 'Escape'])('%s deletes nothing, keeps the panel and gives the focus back', async (way) => {
    show();
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    if (way === 'Cancel') fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    else fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(confirm()).toBeNull();
    expect(screen.getByRole('dialog', { name: 'Ask soc-ai' })).toBeInTheDocument();
    expect(clearButton()).toHaveFocus();
    expect(clearGeneralChat).not.toHaveBeenCalled();
    // The next Escape closes the panel.
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'Ask soc-ai' })).toBeNull();
  });

  it('Escape in the question box closes the question first', async () => {
    show();
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    act(() => box().focus());
    fireEvent.keyDown(box(), { key: 'Escape' });
    expect(confirm()).toBeNull();
    expect(screen.getByRole('dialog', { name: 'Ask soc-ai' })).toBeInTheDocument();
  });

  it('deletes one time on the confirm and puts the focus in the question box', async () => {
    show();
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    vi.mocked(getGeneralChat).mockResolvedValue(EMPTY);
    fireEvent.click(clearButton());
    await waitFor(() => expect(screen.queryByText('An answer.')).toBeNull());
    expect(clearGeneralChat).toHaveBeenCalledTimes(1);
    expect(confirm()).toBeNull();
    expect(box()).toHaveFocus();
  });

  it('states a delete that failed, and keeps the messages', async () => {
    vi.mocked(clearGeneralChat).mockRejectedValue(new Error('down'));
    show();
    await screen.findByText('An answer.');
    fireEvent.click(clearButton());
    fireEvent.click(clearButton());
    expect(await screen.findByText('Could not clear the conversation. Try again.')).toBeInTheDocument();
    expect(screen.getByText('An answer.')).toBeInTheDocument();
  });
});

describe('the focus after a quick question (obs-10)', () => {
  it('goes to the question box', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(EMPTY);
    show();
    const chip = await screen.findByRole('button', { name: 'What datasets do I have?' });
    await act(async () => {});
    chip.focus();
    fireEvent.click(chip);
    await waitFor(() => expect(postGeneralChat).toHaveBeenCalledWith('What datasets do I have?'));
    expect(box()).toHaveFocus();
  });
});

// A stored conversation took a suggested question away under the pointer.
describe('a read of the conversation that is slow', () => {
  const held = () => {
    let land!: (t: ChatThread) => void;
    vi.mocked(getGeneralChat).mockReturnValueOnce(new Promise((resolve) => { land = resolve; }));
    return (t: ChatThread) => act(async () => land(t));
  };
  const chip = () => screen.queryByRole('button', { name: 'What datasets do I have?' });

  it.each([
    ['an empty conversation, then the questions', EMPTY, true],
    ['a stored conversation, and no question in between', FULL, false],
  ])('shows the read, then %s', async (_name, thread, questions) => {
    const land = held();
    show();
    expect(screen.getByTestId('ask-reading')).toHaveTextContent('Reading the conversation');
    expect(chip()).toBeNull();
    await land(thread);
    expect(screen.queryByTestId('ask-reading')).toBeNull();
    expect(!!chip()).toBe(questions);
  });

  it('shows the questions after a read that failed', async () => {
    vi.mocked(getGeneralChat).mockRejectedValueOnce(new Error('down'));
    show();
    expect(await screen.findByRole('button', { name: 'What datasets do I have?' })).toBeEnabled();
  });

  it('keeps a typed question that the analyst sends during the read', async () => {
    const land = held();
    vi.mocked(postGeneralChat).mockReturnValueOnce(new Promise(() => {}));
    show();
    fireEvent.change(box(), { target: { value: 'A typed question' } });
    fireEvent.keyDown(box(), { key: 'Enter' });
    expect(postGeneralChat).toHaveBeenCalledWith('A typed question');
    await land(FULL);
    expect(screen.getByText('An answer.')).toBeInTheDocument();
    expect(screen.getByText('A typed question')).toBeInTheDocument();
  });

  it('keeps a half-typed question', async () => {
    const land = held();
    show();
    fireEvent.change(box(), { target: { value: 'Half a quest' } });
    await land(FULL);
    expect(screen.getByText('An answer.')).toBeInTheDocument();
    expect(box()).toHaveValue('Half a quest');
  });

  describe('and a question of the Dashboard card', () => {
    const FIRST = 'What datasets do I have?';
    const SECOND = 'What did overnight look like?';
    const press = (name: string) =>
      fireEvent.click(within(screen.getByTestId('ask-card')).getByRole('button', { name }));

    it('goes in the box when the panel closes during the read', async () => {
      const land = held();
      render(<App at="/dashboard" />);
      press(FIRST);
      fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
      await land(FULL);
      expect(postGeneralChat).not.toHaveBeenCalled();
      fireEvent.click(screen.getByRole('button', { name: 'Open' }));
      expect(await screen.findByText('An answer.')).toBeInTheDocument();
      expect(box()).toHaveValue(FIRST);
      // The analyst closed the panel, so the console does not send it alone.
      expect(postGeneralChat).not.toHaveBeenCalled();
    });

    it('keeps the text in the box when the panel closes during the read', () => {
      held();
      render(<App at="/dashboard" />);
      press(FIRST);
      fireEvent.change(box(), { target: { value: 'Half a quest' } });
      fireEvent.click(screen.getByRole('button', { name: 'Close Ask soc-ai' }));
      fireEvent.click(screen.getByRole('button', { name: 'Open' }));
      expect(box()).toHaveValue(`Half a quest\n${FIRST}`);
    });

    it('is sent one time after the read, and a second question goes in the box', async () => {
      const land = held();
      render(<App at="/dashboard" />);
      press(FIRST);
      press(FIRST);
      press(SECOND);
      expect(postGeneralChat).not.toHaveBeenCalled();
      await land(EMPTY);
      await waitFor(() => expect(box()).toHaveValue(SECOND));
      expect(vi.mocked(postGeneralChat).mock.calls).toEqual([[FIRST]]);
    });
  });
});
