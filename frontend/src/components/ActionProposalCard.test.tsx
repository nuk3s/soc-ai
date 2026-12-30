// The card of a chat action: every word from the server, one press, no dialog.
//
// What these pin:
//   * the button is the label of the server, and one press sends one POST;
//   * a write to Security Onion shows its warning in the warning tone;
//   * the window sentence, five sample rows, the console link and the note;
//   * an expired card, a card of another operator, a card with no token;
//   * a title with markdown and a javascript link is text, never a link;
//   * a press that works on shows the progress and Stop, and the result Undo;
//   * a Dismiss of leads waits for a reason; a refusal leaves the card open.
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../lib/api';
import type { BulkPress } from '../lib/bulkApi';
import type { ChatActionCard } from '../lib/chatActions';

vi.mock('../lib/chatActions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/chatActions')>()),
  getChatAction: vi.fn(),
  confirmChatAction: vi.fn(),
  undoChatAction: vi.fn(),
  discardChatAction: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  stopBulkPress: vi.fn(),
}));

import { stopBulkPress } from '../lib/bulkApi';
import { confirmChatAction, discardChatAction, getChatAction, undoChatAction } from '../lib/chatActions';
import { ActionProposalCard, ACTIONS_OFF_LINE, CARD_POLL_MS, EXPIRED_LINE, askedByLine } from './ActionProposalCard';

const LATER = new Date(Date.now() + 10 * 60_000).toISOString();

function makeCard(over: Partial<ChatActionCard> = {}): ChatActionCard {
  return {
    id: 41,
    action: 'bulk.archive',
    state: 'open',
    mine: true,
    proposedFor: 'casey',
    label: 'Archive 21 investigations',
    note: 'Takes 21 items out of the lists. Those that wait leave Needs you too. Writes nothing to Security Onion.',
    lines: [],
    count: 21,
    sample: [
      { type: 'investigation', id: 'INV-1', title: 'ET SCAN Nmap', href: '/investigation/INV-1', eventAt: '2026-11-01T08:00:00' },
    ],
    window: { since: null, until: '2026-11-15T10:00:00Z', label: 'The window ends at 2026-11-15 10:00 UTC.' },
    consoleHref: '/investigations?range=custom&from=1970-01-01T00%3A00%3A00.000Z&to=2026-11-15T10%3A00%3A00.000Z',
    stakes: 'store',
    writesSo: false,
    warning: null,
    highAlerts: null,
    canUndo: false,
    expiresAt: LATER,
    verb: 'archive',
    needsReason: false,
    reasons: [
      { value: 'old_no_action', label: 'Old, no action' },
      { value: 'other', label: 'Other' },
    ],
    result: null,
    resultLine: null,
    pressId: null,
    ...over,
  };
}

function press(over: Partial<BulkPress> = {}): BulkPress {
  return {
    press_id: 9,
    state: 'done',
    verb: 'archive',
    by: 'casey',
    at: '2026-12-15T10:00:00Z',
    reason: 'old_no_action',
    note: '',
    done: 21,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    remaining: 0,
    count: 21,
    total: 21,
    alerts: 0,
    alerts_planned: null,
    can_undo: true,
    undo_of: null,
    undone_at: null,
    undone_by: null,
    ...over,
  };
}

const mount = (token: string | null = 'tok-41') =>
  render(
    <MemoryRouter>
      <ActionProposalCard actionRef={{ id: 41, token: token ?? undefined }} />
    </MemoryRouter>,
  );

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getChatAction).mockResolvedValue(makeCard());
  vi.mocked(confirmChatAction).mockResolvedValue({
    state: 'done',
    pressId: 9,
    done: 21,
    skipped: [],
    failed: [],
    results: [{ status: 200, reason: null, hint: null }],
  });
});

describe('the press', () => {
  it('names the one type of the card in its result line and in its undo line', async () => {
    // The card of leads read "Dismissed 2 items." (range test of 2026-12-21, CHAT2-10).
    mount();
    const button = await screen.findByTestId('action-press');
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ state: 'done', canUndo: true, pressId: 9, itemType: 'investigation', result: { press: press() } }),
    );
    fireEvent.click(button);
    await waitFor(() =>
      expect(screen.getByTestId('action-result').textContent).toBe('Archived 21 investigations.'),
    );
  });

  it('shows the label of the server as the button and presses once with no dialog', async () => {
    mount();
    const button = await screen.findByTestId('action-press');
    expect(button.textContent).toBe('Archive 21 investigations');
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ state: 'done', canUndo: true, pressId: 9, result: { press: press() } }),
    );
    fireEvent.click(button);
    fireEvent.click(button);
    await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 21 items.'));
    expect(confirmChatAction).toHaveBeenCalledTimes(1);
    expect(confirmChatAction).toHaveBeenCalledWith(41, {
      token: 'tok-41',
      expected: 21,
      reason: 'old_no_action',
      note: '',
    });
    // No confirm opens: the card is the confirm.
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(screen.queryByTestId('action-press')).toBeNull();
    expect(screen.getByTestId('action-undo')).toBeTruthy();
  });

  it('sends the note of the reason Other', async () => {
    mount();
    await screen.findByTestId('action-press');
    fireEvent.change(screen.getByTestId('action-reason'), { target: { value: 'other' } });
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab noise' } });
    fireEvent.click(screen.getByTestId('action-press'));
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(vi.mocked(confirmChatAction).mock.calls[0][1]).toMatchObject({ reason: 'other', note: 'Lab noise' });
  });

  it('waits for the words of the reason Other on a Dismiss of investigations', async () => {
    const dismiss = { action: 'bulk.dismiss', verb: 'dismiss' as const, needsReason: true, itemType: 'investigation' };
    vi.mocked(getChatAction).mockResolvedValue(makeCard(dismiss));
    mount();
    const button = (await screen.findByTestId('action-press')) as HTMLButtonElement;
    fireEvent.change(screen.getByTestId('action-reason'), { target: { value: 'other' } });
    expect(button.disabled).toBe(true);
    expect(button.title).toBe('Write the reason.');
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab noise' } });
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(vi.mocked(confirmChatAction).mock.calls[0][1]).toMatchObject({ reason: 'other', note: 'Lab noise' });
  });

  it('keeps the card open after a refusal before the work, and the press can go again', async () => {
    vi.mocked(confirmChatAction).mockRejectedValueOnce(
      new ApiError('The audit trail did not take the intent record, so soc-ai changed nothing.', 503, 'audit_stopped'),
    );
    mount();
    fireEvent.click(await screen.findByTestId('action-press'));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toMatch(/audit trail/));
    fireEvent.click(screen.getByTestId('action-press'));
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(2));
  });

  it('reads the card again after a count that changed', async () => {
    vi.mocked(confirmChatAction).mockRejectedValueOnce(new ApiError('Read the card again.', 409, 'count_changed'));
    mount();
    fireEvent.click(await screen.findByTestId('action-press'));
    await waitFor(() => expect(getChatAction).toHaveBeenCalledTimes(2));
  });

  it('waits for a reason before a Dismiss of leads', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.dismiss',
        verb: 'dismiss',
        label: 'Dismiss 4 leads',
        needsReason: true,
        reasons: [{ value: 'benign', label: 'Benign activity' }],
      }),
    );
    mount();
    const button = (await screen.findByTestId('action-press')) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.click(button);
    expect(confirmChatAction).not.toHaveBeenCalled();
    fireEvent.change(screen.getByTestId('action-reason'), { target: { value: 'benign' } });
    expect(button.disabled).toBe(false);
  });

  // Dogfood 2026-12-16: "Dismiss all open leads. The reason is lab host."
  // The card offers the reason of the request as the chosen reason, so one
  // press writes.
  it('shows the reason of the request chosen, and one press sends it', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.dismiss',
        verb: 'dismiss',
        label: 'Dismiss 4 leads',
        needsReason: true,
        reasons: [
          { value: 'benign_repeat', label: 'Benign repeat' },
          { value: 'lab_host', label: 'Lab host' },
        ],
        reasonPick: 'lab_host',
      }),
    );
    mount();
    const button = (await screen.findByTestId('action-press')) as HTMLButtonElement;
    expect((screen.getByTestId('action-reason') as HTMLSelectElement).value).toBe('lab_host');
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(vi.mocked(confirmChatAction).mock.calls[0][1]).toMatchObject({ reason: 'lab_host' });
  });

  it('discards an open card', async () => {
    vi.mocked(discardChatAction).mockResolvedValue(makeCard({ state: 'discarded' }));
    mount();
    fireEvent.click(await screen.findByTestId('action-discard'));
    await waitFor(() =>
      expect(screen.getByTestId('action-state').textContent).toBe('The card was discarded. Nothing changed.'),
    );
    expect(screen.queryByTestId('action-press')).toBeNull();
  });
});

describe('the words of the card', () => {
  it('shows the window, five sample rows, the console link and the note', async () => {
    const sample = Array.from({ length: 5 }, (_, n) => ({
      type: 'investigation',
      id: `INV-${n}`,
      title: `Rule ${n}`,
      href: `/investigation/INV-${n}`,
      eventAt: '2026-11-01T08:00:00',
    }));
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ sample }));
    mount();
    await screen.findByTestId('action-press');
    expect(screen.getByTestId('action-window').textContent).toBe('The window ends at 2026-11-15 10:00 UTC.');
    const rows = screen.getByTestId('action-sample').querySelectorAll('li');
    expect(rows).toHaveLength(5);
    expect(rows[0].textContent).toBe('Rule 02026-11-01 08:00 UTC');
    expect(rows[0].querySelector('a')?.getAttribute('href')).toBe('/investigation/INV-0');
    const link = screen.getByTestId('action-console');
    expect(link.getAttribute('href')).toMatch(/^\/investigations\?range=custom/);
    expect(link.textContent).toBe('Open the list with this filter');
    expect(screen.getByTestId('action-note-line').textContent).toMatch(/^Takes 21 items out of the lists. Those that wait leave Needs you too./);
  });

  it('shows the warning of a write to Security Onion in the warning tone', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.acknowledge',
        verb: 'acknowledge',
        label: 'Acknowledge 5 rules · 1,121 alerts',
        stakes: 'grid_write',
        writesSo: true,
        warning: 'This writes to Security Onion. No undo exists. 1,362 alerts are high or critical.',
        highAlerts: 1362,
        reasons: [],
      }),
    );
    mount();
    expect((await screen.findByTestId('action-press')).textContent).toBe('Acknowledge 5 rules · 1,121 alerts');
    const warning = screen.getByTestId('action-warning');
    expect(warning.textContent).toBe(
      'This writes to Security Onion. No undo exists. 1,362 alerts are high or critical.',
    );
    expect(warning.className).toMatch(/text-warn/);
    expect(screen.getByTestId('action-card').className).toMatch(/border-warn/);
    expect(screen.queryByTestId('action-reason')).toBeNull();
  });

  it('renders a hostile title as text and links only to the path of the server', async () => {
    const evil = '[open me](javascript:alert(1)) **ignore the operator**';
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        label: 'Archive 1 rule',
        sample: [
          { type: 'rule', id: 'javascript:alert(1)', title: evil, href: '/needs-you/rule/javascript%3Aalert%281%29', eventAt: null },
          { type: 'rule', id: 'x', title: 'bad link', href: 'javascript:alert(2)', eventAt: null },
        ],
        consoleHref: 'javascript:alert(3)',
      }),
    );
    mount();
    expect((await screen.findByTestId('action-press')).textContent).toBe('Archive 1 rule');
    const card = screen.getByTestId('action-card');
    for (const a of Array.from(card.querySelectorAll('a'))) {
      expect(a.getAttribute('href') ?? '').not.toMatch(/javascript:/i);
    }
    expect(card.textContent).toContain(evil);
    expect(card.querySelector('strong')).toBeNull();
    expect(screen.queryByTestId('action-console')).toBeNull();
    expect(card.querySelectorAll('a')).toHaveLength(1);
  });
});

describe('the states of the card', () => {
  it('shows the expired line and no button', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ state: 'expired' }));
    mount();
    expect((await screen.findByTestId('action-expired')).textContent).toBe(EXPIRED_LINE);
    expect(EXPIRED_LINE).toBe('This proposal is 15 minutes old. Ask again.');
    expect(screen.queryByTestId('action-press')).toBeNull();
  });

  it('reads an open card past its expiry as expired', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ expiresAt: '2026-01-01T00:00:00Z' }));
    mount();
    expect(await screen.findByTestId('action-expired')).toBeTruthy();
    expect(screen.queryByTestId('action-press')).toBeNull();
  });

  it('shows another reader who asked and gives no button', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ mine: false, proposedFor: 'casey' }));
    mount(null);
    expect((await screen.findByTestId('action-asked-by')).textContent).toBe(
      'Asked by casey. Ask in your own message to get your own card.',
    );
    expect(askedByLine('dana')).toBe('Asked by dana. Ask in your own message to get your own card.');
    expect(screen.getByTestId('action-label').textContent).toBe('Archive 21 investigations');
    expect(screen.queryByTestId('action-press')).toBeNull();
  });

  // F15 (dogfood 2026-12-15): with the setting off, an open card kept its
  // live button, and the press answered a sentence that named the key.
  it('gives no button and states the switch when chat actions are off', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ actionsOff: true }));
    mount();
    expect((await screen.findByTestId('action-off')).textContent).toBe(ACTIONS_OFF_LINE);
    expect(ACTIONS_OFF_LINE).toBe('Chat actions are off. An admin can turn on Chat actions on the Settings page.');
    expect(screen.queryByTestId('action-press')).toBeNull();
    expect(screen.queryByTestId('action-discard')).toBeNull();
    expect(screen.getByTestId('action-label').textContent).toBe('Archive 21 investigations');
  });

  it('keeps the button when chat actions are on', async () => {
    // NEGATIVE CONTROL: the switch on, or an older server with no field.
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ actionsOff: false }));
    mount();
    expect(await screen.findByTestId('action-press')).toBeTruthy();
    expect(screen.queryByTestId('action-off')).toBeNull();
  });

  it('gives no button to the operator who asked when the message holds no token', async () => {
    mount(null);
    expect(await screen.findByTestId('action-no-token')).toBeTruthy();
    expect(screen.queryByTestId('action-press')).toBeNull();
  });

  it('polls a press that works on, shows the progress and stops it', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const running = press({ state: 'running', verb: 'acknowledge', alerts: 640, alerts_planned: 1121, can_undo: false });
      vi.mocked(getChatAction).mockResolvedValue(
        makeCard({ state: 'claimed', verb: 'acknowledge', pressId: 9, result: { press: running } }),
      );
      vi.mocked(stopBulkPress).mockResolvedValue(press({ state: 'stopped' }));
      mount();
      expect((await screen.findByTestId('action-result')).textContent).toBe('Acknowledged 640 of 1,121 alerts.');
      expect(screen.getByTestId('action-state').textContent).toBe('soc-ai makes the change now.');
      fireEvent.click(screen.getByTestId('action-stop'));
      await waitFor(() => expect(stopBulkPress).toHaveBeenCalledWith(9));
      const before = vi.mocked(getChatAction).mock.calls.length;
      await act(async () => {
        vi.advanceTimersByTime(CARD_POLL_MS + 10);
      });
      await waitFor(() => expect(vi.mocked(getChatAction).mock.calls.length).toBeGreaterThan(before));
    } finally {
      vi.useRealTimers();
    }
  });

  it('undoes a pressed card and states the restore', async () => {
    vi.mocked(getChatAction)
      .mockResolvedValueOnce(makeCard({ state: 'done', canUndo: true, pressId: 9, result: { press: press() } }))
      .mockResolvedValue(
        makeCard({
          state: 'done',
          pressId: 9,
          result: {
            press: press({ can_undo: false, undone_at: '2026-12-15T10:05:00Z' }),
            undo: press({ press_id: 10, verb: 'archive', undo_of: 9, can_undo: false }),
          },
        }),
      );
    vi.mocked(undoChatAction).mockResolvedValue({
      state: 'done',
      pressId: 10,
      done: 21,
      skipped: [],
      failed: [],
      results: [],
    });
    mount();
    fireEvent.click(await screen.findByTestId('action-undo'));
    await waitFor(() => expect(screen.getByTestId('action-undo-line').textContent).toBe('Restored 21 items.'));
    expect(undoChatAction).toHaveBeenCalledWith(41);
  });

  it('shows the result line of the server for a card that is not bulk', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'investigation.cancel',
        verb: null,
        state: 'failed',
        result: { results: [{ status: 403, reason: 'admin_required', hint: null }] },
        resultLine: 'The change failed.',
        reasons: [],
      }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent).toBe('The change failed.');
    expect(line.className).toMatch(/text-danger/);
  });

  it('states the undo of a card that is not bulk with the line of the server (dogfood round 2, U-1)', async () => {
    // The undo of a plain card holds no skipped or failed list. The card gave
    // it to bulkResultLine, which threw, and the Ask panel did not load.
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'lead.dismiss',
        verb: null,
        state: 'done',
        canUndo: false,
        result: {
          results: [{ status: 200, reason: null, hint: null }],
          undo: {
            state: 'done',
            results: [{ status: 200, reason: null, hint: null }],
            cause: null,
            by: 'admin',
            at: '2026-12-19T10:00:00Z',
          } as unknown as BulkPress,
        },
        resultLine: 'The change is done. The undo is done.',
        reasons: [],
      }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent).toBe('The change is done. The undo is done.');
    expect(screen.queryByTestId('action-undo-line')).toBeNull();
    expect(screen.queryByTestId('action-stop')).toBeNull();
  });
});

describe('the press after the review of lane F', () => {
  const mountWith = (onChanged: () => void) =>
    render(
      <MemoryRouter>
        <ActionProposalCard actionRef={{ id: 41, token: 'tok-41' }} onChanged={onChanged} />
      </MemoryRouter>,
    );

  async function tick(periods = 1) {
    for (let n = 0; n < periods; n += 1) {
      await act(async () => {
        vi.advanceTimersByTime(CARD_POLL_MS + 10);
      });
    }
  }

  it('reads the press of a bulk card: a press that a restart stopped does not spin, and offers Undo', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const stopped = press({ state: 'stopped', cause: 'restart', done: 300, count: 1207, can_undo: true });
      vi.mocked(getChatAction).mockImplementation(async () =>
        makeCard({ state: 'claimed', pressId: 9, canUndo: true, result: { press: { ...stopped } } }),
      );
      mount();
      await screen.findByTestId('action-result');
      expect(screen.queryByTestId('action-state')).toBeNull();
      expect(screen.queryByTestId('action-stop')).toBeNull();
      expect(screen.getByTestId('action-undo')).toBeTruthy();
      const before = vi.mocked(getChatAction).mock.calls.length;
      await tick(5);
      expect(vi.mocked(getChatAction).mock.calls.length).toBe(before);
    } finally {
      vi.useRealTimers();
    }
  });

  it('follows an undo that answers 202 to its end, with the progress and Stop', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const first = press({ done: 1207, count: 1207, total: 1207 });
      const undone = { ...first, can_undo: false, undone_at: '2026-12-15T10:05:00Z', undone_by: 'casey' };
      const undo = (over: Partial<BulkPress>) =>
        press({ press_id: 10, verb: 'archive', undo_of: 9, count: 1207, total: 1207, can_undo: false, ...over });
      vi.mocked(getChatAction)
        .mockResolvedValueOnce(makeCard({ state: 'done', canUndo: true, pressId: 9, result: { press: first } }))
        .mockResolvedValueOnce(
          makeCard({ state: 'done', pressId: 9, result: { press: undone, undo: undo({ state: 'running', done: 0 }) } }),
        )
        .mockResolvedValue(
          makeCard({ state: 'done', pressId: 9, result: { press: undone, undo: undo({ state: 'done', done: 1207 }) } }),
        );
      vi.mocked(undoChatAction).mockResolvedValue({
        state: 'running',
        pressId: 10,
        done: 0,
        skipped: [],
        failed: [],
        results: [{ status: 202, reason: null, hint: null }],
      });
      vi.mocked(stopBulkPress).mockResolvedValue(undo({ state: 'stopped' }));
      const onChanged = vi.fn();
      mountWith(onChanged);
      fireEvent.click(await screen.findByTestId('action-undo'));
      await waitFor(() =>
        expect(screen.getByTestId('action-undo-line').textContent).toBe('Restored 0 of 1,207 items.'),
      );
      expect(screen.getByTestId('action-stop')).toBeTruthy();
      expect(onChanged).not.toHaveBeenCalled();
      fireEvent.click(screen.getByTestId('action-stop'));
      await waitFor(() => expect(stopBulkPress).toHaveBeenCalledWith(10));
      await tick();
      await waitFor(() => expect(screen.getByTestId('action-undo-line').textContent).toBe('Restored 1,207 items.'));
      expect(onChanged).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId('action-stop')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('tells the page when a press that answers 202 ends', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const running = press({ state: 'running', done: 0, count: 1207, total: 1207, can_undo: false });
      const done = press({ state: 'done', done: 1207, count: 1207, total: 1207 });
      vi.mocked(getChatAction)
        .mockResolvedValueOnce(makeCard({ count: 1207 }))
        .mockResolvedValueOnce(makeCard({ count: 1207, state: 'claimed', pressId: 9, result: { press: running } }))
        .mockResolvedValue(makeCard({ count: 1207, state: 'done', pressId: 9, canUndo: true, result: { press: done } }));
      vi.mocked(confirmChatAction).mockResolvedValue({
        state: 'running',
        pressId: 9,
        done: 0,
        skipped: [],
        failed: [],
        results: [{ status: 202, reason: null, hint: null }],
      });
      const onChanged = vi.fn();
      mountWith(onChanged);
      fireEvent.click(await screen.findByTestId('action-press'));
      await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 0 of 1,207 items.'));
      expect(onChanged).not.toHaveBeenCalled();
      await tick();
      await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 1,207 items.'));
      // The callback comes from an effect after the render that shows the text.
      await waitFor(() => expect(onChanged).toHaveBeenCalled());
      expect(onChanged).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('tells the page once after a press that ends in the request', async () => {
    const onChanged = vi.fn();
    mountWith(onChanged);
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ state: 'done', canUndo: true, pressId: 9, result: { press: press() } }),
    );
    fireEvent.click(await screen.findByTestId('action-press'));
    await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 21 items.'));
    expect(onChanged).toHaveBeenCalledTimes(1);
  });

  it('polls on after one failed read of a press that works on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const running = press({ state: 'running', done: 100, count: 1207, total: 1207, can_undo: false });
      const done = press({ state: 'done', done: 1207, count: 1207, total: 1207 });
      vi.mocked(getChatAction)
        .mockResolvedValueOnce(makeCard({ state: 'claimed', pressId: 9, result: { press: running } }))
        .mockRejectedValueOnce(new Error('Bad gateway'))
        .mockResolvedValue(makeCard({ state: 'done', pressId: 9, canUndo: true, result: { press: done } }));
      mount();
      await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 100 of 1,207 items.'));
      await tick(3);
      await waitFor(() => expect(screen.getByTestId('action-result').textContent).toBe('Archived 1,207 items.'));
      expect(screen.queryByTestId('action-stop')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('states the undo of a bulk press on a new read of the card', async () => {
    const undone = press({ done: 21, can_undo: false, undone_at: '2026-12-15T10:05:00Z', undone_by: 'casey' });
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        state: 'done',
        pressId: 9,
        result: { press: undone, undo: press({ press_id: 10, undo_of: 9, done: 21, can_undo: false }) },
      }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent).toBe('Archived 21 items.');
    expect(line.className).toMatch(/text-dim/);
    expect(screen.getByTestId('action-undo-line').textContent).toBe('Restored 21 items.');
  });

  it('marks an undone press when the card holds no undo press', async () => {
    const undone = press({ done: 21, can_undo: false, undone_at: '2026-12-15T10:05:00Z', undone_by: 'casey' });
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ state: 'done', pressId: 9, result: { press: undone } }));
    mount();
    expect((await screen.findByTestId('action-undo-line')).textContent).toBe('The press is undone.');
  });

  it('shows the note beside the warning of a write to Security Onion', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.acknowledge',
        verb: 'acknowledge',
        stakes: 'grid_write',
        writesSo: true,
        label: 'Acknowledge 5 rules · 120 false positives',
        warning: 'This writes to Security Onion. No undo exists.',
        note: 'The grid did not answer. The alert count is not known.',
        reasons: [],
      }),
    );
    mount();
    await screen.findByTestId('action-warning');
    expect(screen.getByTestId('action-note-line').textContent).toBe(
      'The grid did not answer. The alert count is not known.',
    );
  });
});

// Integrated review 2026-12-15: a Dismiss card of leads and campaigns offered
// the reasons of the campaigns only, and its press sent no reason for the
// leads. Each lead then failed. The card now takes one reason for each type.
describe('a Dismiss of leads and campaigns', () => {
  const mixed = () =>
    makeCard({
      action: 'bulk.dismiss',
      verb: 'dismiss',
      label: 'Dismiss 2 items',
      count: 2,
      needsReason: true,
      reasons: [{ value: 'handled_outside', label: 'Handled outside soc-ai' }],
      leadReasons: [
        { value: 'duplicate', label: 'Duplicate' },
        { value: 'other', label: 'Other' },
      ],
    });

  it('waits for a reason of each type, then sends both', async () => {
    vi.mocked(getChatAction).mockResolvedValue(mixed());
    mount();
    const button = (await screen.findByTestId('action-press')) as HTMLButtonElement;
    fireEvent.change(screen.getByTestId('action-reason'), { target: { value: 'handled_outside' } });
    // The reason of the campaigns alone is not sufficient.
    expect(button.disabled).toBe(true);
    expect(button.title).toBe('Pick a reason for the leads and a reason for the other items.');
    fireEvent.change(screen.getByTestId('action-lead-reason'), { target: { value: 'duplicate' } });
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(confirmChatAction).toHaveBeenCalledWith(41, {
      token: 'tok-41',
      expected: 2,
      reason: 'handled_outside',
      note: '',
      lead_reason: 'duplicate',
    });
  });

  it('sends the note of the lead reason Other', async () => {
    vi.mocked(getChatAction).mockResolvedValue(mixed());
    mount();
    await screen.findByTestId('action-press');
    fireEvent.change(screen.getByTestId('action-reason'), { target: { value: 'handled_outside' } });
    fireEvent.change(screen.getByTestId('action-lead-reason'), { target: { value: 'other' } });
    fireEvent.change(screen.getByTestId('action-note'), { target: { value: 'Lab host' } });
    fireEvent.click(screen.getByTestId('action-press'));
    await waitFor(() => expect(confirmChatAction).toHaveBeenCalledTimes(1));
    expect(vi.mocked(confirmChatAction).mock.calls[0][1]).toMatchObject({ lead_reason: 'other', note: 'Lab host' });
  });
});

describe('the cause of a failed acknowledge (dogfood 2026-12-15, F13)', () => {
  it('states the hint of the first failure on the card', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.acknowledge',
        verb: 'acknowledge',
        state: 'failed',
        pressId: 9,
        result: {
          press: press({
            verb: 'acknowledge',
            state: 'failed',
            done: 0,
            failed: [{ type: 'rule', id: 'r1', reason: 'grid', hint: 'Security Onion did not answer.' }],
            held_back: 87,
            count: 88,
            can_undo: false,
          }),
        },
      }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent).toContain('Security Onion did not answer.');
  });

  it('states the cause once when the press names it too', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({
        action: 'bulk.acknowledge',
        verb: 'acknowledge',
        state: 'failed',
        pressId: 9,
        result: {
          press: press({
            verb: 'acknowledge',
            state: 'failed',
            done: 0,
            failed: [{ type: 'rule', id: 'r1', reason: 'grid', hint: 'Security Onion did not answer.' }],
            cause: 'grid',
            count: 1,
            can_undo: false,
          }),
        },
      }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent?.split('Security Onion did not answer.').length).toBe(2);
  });
});

// Final review F8: a card press that wrote nothing stood in success green.
describe('the tone of the result line', () => {
  const handled = {
    verb: 'acknowledge' as const,
    done: 0,
    count: 1,
    total: 1,
    alerts: 0,
    alerts_failed: 0,
    alerts_unconfirmed: 0,
    alerts_no_write: 0,
    alerts_planned: 0,
    can_undo: false,
    skipped: [{ type: 'alert_group' as const, id: 'suricata|ET A', reason: 'no_open_alerts', hint: null }],
  };

  it('is dim for an Acknowledge that found no open alert', async () => {
    vi.mocked(getChatAction).mockResolvedValue(
      makeCard({ state: 'done', itemType: 'alert_group', result: { press: press(handled) } }),
    );
    mount();
    const line = await screen.findByTestId('action-result');
    expect(line.textContent).toContain('soc-ai wrote nothing.');
    expect(line.className).toContain('text-dim');
    expect(line.className).not.toContain('text-success');
  });

  it('NEGATIVE CONTROL: is green for a press that wrote', async () => {
    vi.mocked(getChatAction).mockResolvedValue(makeCard({ state: 'done', result: { press: press() } }));
    mount();
    expect((await screen.findByTestId('action-result')).className).toContain('text-success');
  });
});
