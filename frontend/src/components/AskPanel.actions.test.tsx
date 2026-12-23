// The chat action cards in the Ask soc-ai panel, in all five scopes.
//
// An answer renders its bubble, then the card of its scope (a verdict, a
// hunt), then one card per entry of `actions`. An answer with no card keeps
// its row. The hunt chat carries its cards through its own wire shape.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatThread } from '../lib/api';
import type { ChatActionCard } from '../lib/chatActions';
import type { ChatMessage } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getGeneralChat: vi.fn(),
  postGeneralChat: vi.fn(),
  clearGeneralChat: vi.fn(),
  getHostChat: vi.fn(),
  postHostChat: vi.fn(),
  getLeadChat: vi.fn(),
  postLeadChat: vi.fn(),
  getHuntChat: vi.fn(),
  postHuntChat: vi.fn(),
  getChatThread: vi.fn(),
  postChat: vi.fn(),
}));
vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
}));

import { getChatThread, getGeneralChat, getHostChat, getHuntChat, getLeadChat } from '../lib/api';
import { CHAT_ACTION_EVENT, confirmChatAction, getChatAction } from '../lib/chatActions';
import { ScopedPage, WithChat } from '../test/chatHarness';
import { actionRow } from './AskPanel';

// TEST-NET-1 (RFC 5737). The leak gate reads tests too.
const HOST = '192.0.2.10';

const card = (id: number, label: string): ChatActionCard => ({
  id,
  action: 'bulk.archive',
  state: 'open',
  mine: true,
  proposedFor: 'casey',
  label,
  note: 'Takes the records out of the lists. Writes nothing to Security Onion.',
  lines: [],
  count: 3,
  sample: [],
  window: null,
  consoleHref: null,
  stakes: 'store',
  writesSo: false,
  warning: null,
  highAlerts: null,
  canUndo: false,
  expiresAt: new Date(Date.now() + 600_000).toISOString(),
  verb: 'archive',
  needsReason: false,
  reasons: [{ value: 'old_no_action', label: 'Old, no action' }],
  result: null,
  resultLine: null,
  pressId: null,
});

const thread = (messages: ChatMessage[]): ChatThread => ({ messages, pending: false });

const withCards: ChatMessage = {
  role: 'assistant',
  text: 'Three investigations match. Press the card to archive them.',
  actions: [{ id: 1, token: 'tok-1' }],
};

function App({ at }: { at: string }) {
  return (
    <MemoryRouter initialEntries={[at]}>
      <WithChat>
        <Routes>
          <Route path="/dashboard" element={<div data-testid="page-plain" />} />
          <Route path="/hosts/:ip" element={<ScopedPage scope={{ kind: 'host', id: HOST, name: 'web-01' }} />} />
          <Route path="/leads/:id" element={<ScopedPage scope={{ kind: 'lead', id: '12', name: 'Lead 12' }} />} />
          <Route path="/hunts/:id" element={<ScopedPage scope={{ kind: 'hunt', id: 'h-1', name: 'Hunt 1' }} />} />
          <Route
            path="/investigation/:id"
            element={<ScopedPage scope={{ kind: 'investigation', id: 'INV-1', name: 'INV-1' }} />}
          />
        </Routes>
      </WithChat>
    </MemoryRouter>
  );
}

const open = () => fireEvent.click(screen.getAllByRole('button', { name: /^Ask soc-ai/ })[0]);

beforeEach(() => {
  sessionStorage.clear();
  vi.clearAllMocks();
  vi.mocked(getChatAction).mockImplementation(async (id) => card(id, `Archive ${id} card`));
  vi.mocked(getGeneralChat).mockResolvedValue(thread([withCards]));
  vi.mocked(getHostChat).mockResolvedValue(thread([withCards]));
  vi.mocked(getLeadChat).mockResolvedValue(thread([withCards]));
  vi.mocked(getChatThread).mockResolvedValue(thread([withCards]));
  vi.mocked(getHuntChat).mockResolvedValue({
    messages: [{ role: 'assistant', text: withCards.text, tools: null, actions: withCards.actions } as never],
    pending: false,
  });
});

describe('the cards in each scope', () => {
  it.each([
    ['general', '/dashboard'],
    ['host', `/hosts/${HOST}`],
    ['lead', '/leads/12'],
    ['hunt', '/hunts/h-1'],
    ['investigation', '/investigation/INV-1'],
  ])('renders the bubble, then the card, in the %s scope', async (_kind, at) => {
    render(<App at={at} />);
    open();
    const press = await screen.findByTestId('action-press');
    expect(press.textContent).toBe('Archive 1 card');
    const row = screen.getByTestId('chat-action-cards');
    expect(row.textContent).toContain('Three investigations match.');
    // The bubble comes before the card.
    const text = row.textContent ?? '';
    expect(text.indexOf('Three investigations match.')).toBeLessThan(text.indexOf('Archive 1 card'));
  });

  it('renders a verdict card and an action card of one answer', async () => {
    vi.mocked(getChatThread).mockResolvedValue(
      thread([
        {
          role: 'assistant',
          text: 'The evidence points to a scanner.',
          messageId: 5,
          kind: 'verdict_proposal',
          validation: 'pass',
          token: 'v-tok',
          applied: false,
          proposal: { verdict: 'false_positive', confidence: 0.9, rationale: 'A known scanner.' },
          actions: [{ id: 2, token: 'tok-2' }],
        } as ChatMessage,
      ]),
    );
    render(<App at="/investigation/INV-1" />);
    open();
    expect(await screen.findByTestId('chat-verdict-proposal')).toBeTruthy();
    expect((await screen.findByTestId('action-press')).textContent).toBe('Archive 2 card');
  });

  it('shows the answer text with a verdict card (dogfood 2026-12-15)', async () => {
    // The answer told the operator that a second proposal was refused. The
    // panel showed the verdict card alone, and no sentence stated the refusal.
    vi.mocked(getChatThread).mockResolvedValue(
      thread([
        {
          role: 'assistant',
          text: 'The verdict proposal is recorded. The archive proposal was refused.',
          messageId: 6,
          kind: 'verdict_proposal',
          validation: 'pass',
          token: 'v-tok',
          applied: false,
          proposal: { verdict: 'false_positive', confidence: 0.9, rationale: 'A known scanner.' },
        } as ChatMessage,
      ]),
    );
    render(<App at="/investigation/INV-1" />);
    open();
    const card = await screen.findByTestId('chat-verdict-proposal');
    const row = card.parentElement as HTMLElement;
    expect(row.textContent).toContain('The archive proposal was refused.');
    const text = row.textContent ?? '';
    expect(text.indexOf('The archive proposal was refused.')).toBeLessThan(text.indexOf('Proposed verdict'));
  });

  it('renders three cards of one answer in order', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(
      thread([{ ...withCards, actions: [{ id: 1, token: 'a' }, { id: 2, token: 'b' }, { id: 3, token: 'c' }] }]),
    );
    render(<App at="/dashboard" />);
    open();
    await waitFor(() => expect(screen.getAllByTestId('action-press')).toHaveLength(3));
    expect(screen.getAllByTestId('action-press').map((b) => b.textContent)).toEqual([
      'Archive 1 card',
      'Archive 2 card',
      'Archive 3 card',
    ]);
  });

  it('keeps a plain answer as a plain bubble', async () => {
    vi.mocked(getGeneralChat).mockResolvedValue(thread([{ role: 'assistant', text: 'Nothing to change.' }]));
    render(<App at="/dashboard" />);
    open();
    expect(await screen.findByText('Nothing to change.')).toBeTruthy();
    expect(screen.queryByTestId('chat-action-cards')).toBeNull();
    expect(getChatAction).not.toHaveBeenCalled();
  });

  it('tells the page after a press', async () => {
    vi.mocked(confirmChatAction).mockResolvedValue({
      state: 'done',
      pressId: 3,
      done: 3,
      skipped: [],
      failed: [],
      results: [],
    });
    const heard = vi.fn();
    window.addEventListener(CHAT_ACTION_EVENT, heard);
    try {
      render(<App at="/dashboard" />);
      open();
      fireEvent.click(await screen.findByTestId('action-press'));
      await waitFor(() => expect(heard).toHaveBeenCalledTimes(1));
      expect(getGeneralChat).toHaveBeenCalledTimes(2);
    } finally {
      window.removeEventListener(CHAT_ACTION_EVENT, heard);
    }
  });
});

describe('actionRow', () => {
  it('gives the row of the scope back when the answer has no card', () => {
    const base = <div key={0}>base</div>;
    expect(actionRow({ role: 'assistant', text: 'x' }, 0, base)).toBe(base);
    expect(actionRow({ role: 'user', text: 'archive', actions: [{ id: 1 }] } as ChatMessage, 0, null)).toBeNull();
  });
});
