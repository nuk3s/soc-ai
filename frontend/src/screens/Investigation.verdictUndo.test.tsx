// The chat verdict card: the warning before Apply, and the Undo after it
// (owner decision of round 2, plan section 6, item 11). The dogfood saw a card
// offer false positive at 0.60 over the true positive of an analyst, and a
// press of it took the true positive out of Needs you with no undo.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { ChatMessage, Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn(),
  postChat: vi.fn(),
  resolveInvestigation: vi.fn(),
  undoResolveInvestigation: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
}));

import { ApiError, getChatThread, resolveInvestigation, undoResolveInvestigation } from '../lib/api';
import { WithChat } from '../test/chatHarness';
import { Investigation } from './Investigation';

const WARNING = [
  'This replaces the true positive that alice set on 2026-12-19 10:03 UTC.',
  'This takes the investigation out of Needs you.',
];

const card = (over: Record<string, unknown> = {}): ChatMessage =>
  ({
    role: 'assistant',
    text: 'The payload names the backup job.',
    kind: 'verdict_proposal',
    messageId: 7,
    token: 't',
    validation: 'pass',
    applied: false,
    verdictState: 'k1',
    warning: WARNING,
    proposal: {
      verdict: 'false_positive',
      confidence: 0.6,
      rationale: 'The payload names the backup job.',
      citations: ['t_decode_payload'],
      recommended_actions: [],
    },
    ...over,
  }) as unknown as ChatMessage;

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET MALWARE Beacon',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '192.0.2.9',
    verdict: 'true_positive',
    conf: 1,
    rationale: 'Verdict set by alice.',
    summary: [{ t: 'text', v: 'x' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const thread = (m: ChatMessage) => ({ messages: [m], pending: false });

beforeEach(() => {
  sessionStorage.clear();
  vi.mocked(getChatThread).mockReset().mockResolvedValue(thread(card()));
  vi.mocked(resolveInvestigation).mockReset().mockResolvedValue({});
  vi.mocked(undoResolveInvestigation).mockReset();
});

const mount = (onVerdictApplied?: () => void, i: Inv = inv()) =>
  render(
    <MemoryRouter>
      <WithChat>
        <Investigation inv={i} layout="page" onVerdictApplied={onVerdictApplied} />
      </WithChat>
    </MemoryRouter>,
  );

const openPanel = () =>
  fireEvent.click(screen.getAllByRole('button', { name: 'Ask soc-ai about this investigation' })[0]);

describe('the verdict card warning', () => {
  it('states the warning of the server before the press, in the warning tone', async () => {
    mount();
    openPanel();
    const box = await screen.findByTestId('verdict-warning');
    expect([...box.children].map((line) => line.textContent)).toEqual(WARNING);
    expect([...box.children].every((line) => line.className.includes('text-warn'))).toBe(true);
    // The warning stands above the button.
    const cardText = screen.getByTestId('chat-verdict-proposal').textContent ?? '';
    expect(cardText.indexOf(WARNING[1])).toBeLessThan(cardText.indexOf('Apply verdict'));
  });

  it('Apply sends the key of the read', async () => {
    mount();
    openPanel();
    const target = await screen.findByTestId('verdict-apply');
    await act(async () => {
      fireEvent.click(target);
    });
    expect(resolveInvestigation).toHaveBeenCalledWith('INV-1', 7, 't', 'k1');
  });

  it('offers no Apply on a card with no read of the warning', async () => {
    // A seed card, or a read of the server that failed.
    vi.mocked(getChatThread).mockResolvedValue(
      thread(
        card({
          verdictState: null,
          warning: ['soc-ai could not read the investigation. Read the card again before you apply.'],
        }),
      ),
    );
    mount();
    openPanel();
    expect(await screen.findByText(/could not read the investigation/)).toBeTruthy();
    expect(screen.queryByTestId('verdict-apply')).toBeNull();
  });

  it('control: a card with no warning has no warning box and offers Apply', async () => {
    vi.mocked(getChatThread).mockResolvedValue(thread(card({ warning: [] })));
    mount();
    openPanel();
    expect(await screen.findByTestId('verdict-apply')).toBeTruthy();
    expect(screen.queryByTestId('verdict-warning')).toBeNull();
  });

  it('reads the card again when the investigation changed after the read', async () => {
    vi.mocked(resolveInvestigation).mockRejectedValue(
      new ApiError(
        'The investigation changed after you read this card, so soc-ai changed nothing. Read the card again.',
        409,
        'card_changed',
      ),
    );
    mount();
    openPanel();
    const button = await screen.findByTestId('verdict-apply');
    const before = vi.mocked(getChatThread).mock.calls.length;
    await act(async () => {
      fireEvent.click(button);
    });
    expect((await screen.findByTestId('verdict-error')).textContent).toContain('Read the card again.');
    await waitFor(() => expect(vi.mocked(getChatThread).mock.calls.length).toBeGreaterThan(before));
  });
});

describe('the verdict card undo', () => {
  it('after Apply the card reads again and offers Undo to the presser', async () => {
    const applied = vi.fn();
    vi.mocked(getChatThread)
      .mockResolvedValueOnce(thread(card()))
      .mockResolvedValue(thread(card({ applied: true, appliedBy: 'analyst', undoToken: 'u-tok', warning: null })));
    mount(applied);
    openPanel();
    const target = await screen.findByTestId('verdict-apply');
    await act(async () => {
      fireEvent.click(target);
    });
    await waitFor(() => expect(applied).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('✓ Applied')).toBeTruthy();
    expect(await screen.findByTestId('verdict-undo')).toBeTruthy();
    expect(screen.queryByTestId('verdict-warning')).toBeNull();
  });

  it('Undo sends the undo token, reads the card again and tells the page', async () => {
    const applied = vi.fn();
    vi.mocked(getChatThread)
      .mockResolvedValueOnce(thread(card({ applied: true, appliedBy: 'analyst', undoToken: 'u-tok' })))
      .mockResolvedValue(
        thread(card({ applied: true, appliedBy: 'analyst', undoneBy: 'analyst', undoneAt: '2026-12-19T10:05:00Z' })),
      );
    vi.mocked(undoResolveInvestigation).mockResolvedValue({
      ok: true,
      verdict: 'true_positive',
      undoneBy: 'analyst',
      undoneAt: '2026-12-19T10:05:00Z',
    });
    mount(applied);
    openPanel();
    const target = await screen.findByTestId('verdict-undo');
    await act(async () => {
      fireEvent.click(target);
    });
    expect(undoResolveInvestigation).toHaveBeenCalledWith('INV-1', 7, 'u-tok');
    await waitFor(() => expect(applied).toHaveBeenCalledTimes(1));
    expect((await screen.findByTestId('verdict-undone')).textContent).toBe(
      'analyst undid this verdict. The earlier verdict is back.',
    );
    expect(screen.queryByTestId('verdict-undo')).toBeNull();
  });

  it('states the refusal of the server when an executed action blocks the Undo', async () => {
    const hint =
      'An operator executed the action Acknowledge after this verdict. An undo cannot take back a write to ' +
      'Security Onion, so soc-ai changed nothing. Set the verdict on the investigation page.';
    vi.mocked(getChatThread).mockResolvedValue(thread(card({ applied: true, undoToken: 'u-tok' })));
    vi.mocked(undoResolveInvestigation).mockRejectedValue(new ApiError(hint, 409, 'action_executed'));
    mount();
    openPanel();
    const target = await screen.findByTestId('verdict-undo');
    await act(async () => {
      fireEvent.click(target);
    });
    expect((await screen.findByTestId('verdict-error')).textContent).toBe(hint);
  });

  it('states a later verdict and offers no Undo after a reload (dogfood round 2, U-5)', async () => {
    const line = 'A later verdict replaced this verdict. Set the verdict on the investigation page.';
    vi.mocked(getChatThread).mockResolvedValue(
      thread(card({ applied: true, appliedBy: 'admin', undoToken: null, warning: [line] })),
    );
    mount();
    openPanel();
    expect((await screen.findByTestId('verdict-warning')).textContent).toBe(line);
    expect(screen.getByText('✓ Applied')).toBeTruthy();
    expect(screen.queryByTestId('verdict-undo')).toBeNull();
  });

  it('reads the card again after an Undo that a later verdict refused (dogfood round 2, U-5)', async () => {
    const hint = 'The verdict changed after this apply, so soc-ai changed nothing. Set the verdict on the investigation page.';
    const applied = vi.fn();
    vi.mocked(getChatThread).mockResolvedValue(thread(card({ applied: true, undoToken: 'u-tok', warning: null })));
    vi.mocked(undoResolveInvestigation).mockRejectedValue(new ApiError(hint, 409, 'verdict_changed'));
    mount(applied);
    openPanel();
    const target = await screen.findByTestId('verdict-undo');
    const before = vi.mocked(getChatThread).mock.calls.length;
    await act(async () => {
      fireEvent.click(target);
    });
    expect((await screen.findByTestId('verdict-error')).textContent).toBe(hint);
    await waitFor(() => expect(vi.mocked(getChatThread).mock.calls.length).toBeGreaterThan(before));
    await waitFor(() => expect(applied).toHaveBeenCalledTimes(1));
  });

  it('another reader sees the apply and no Undo', async () => {
    vi.mocked(getChatThread).mockResolvedValue(thread(card({ applied: true, appliedBy: 'eve' })));
    mount();
    openPanel();
    expect(await screen.findByText('✓ Applied')).toBeTruthy();
    expect(screen.queryByTestId('verdict-undo')).toBeNull();
  });
});
