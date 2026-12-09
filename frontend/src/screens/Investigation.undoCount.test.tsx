// The head of the recommended actions after an Undo on a card (second walk
// on the range 2026-11-23, K1). The page loaded with the action dismissed,
// and the server sent `waits: false` for it. The Undo changed the card, and
// the head kept "0 actions wait for you" over a live card until a reload.
// The page now reads the investigation again after a restore, and the server
// decides whether the action waits.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv, RecommendedAction } from '../lib/types';

const restoreAction = vi.fn();
const dismissAction = vi.fn();
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  getDismissScope: vi.fn().mockResolvedValue({ leaves: [] }),
  dismissAction: (...a: unknown[]) => dismissAction(...a),
  restoreAction: (...a: unknown[]) => restoreAction(...a),
}));

import { Investigation } from './Investigation';

const inv = (actions: RecommendedAction[], verdict: Inv['verdict'] = 'true_positive'): Inv =>
  ({
    id: 'INV-1',
    groupId: 'ev-1',
    name: 'ET EXPLOIT Example Upload Request',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.7',
    verdict,
    conf: 0.9,
    rationale: 'An upload.',
    summary: [{ t: 'text', v: 'An upload.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions,
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as Inv;

const ESCALATE: RecommendedAction = { id: 'a0', title: 'Escalate to case', tag: 'escalate', rationale: 'Open a case.' };
const DISMISSED = { dismissed: true, dismissedBy: 'analyst', dismissedAt: '2026-11-23T10:00:00Z', waits: false };

// The read of the investigation, as the page and the drawer start it after
// a write. Each test sets the record that the server gives.
const reread = vi.fn<() => Promise<Inv>>();

/** The page with the record of the load, and a read again on each write. */
function Page({ loaded }: { loaded: Inv }) {
  const [shown, setShown] = useState(loaded);
  return (
    <Investigation inv={shown} layout="page" onVerdictApplied={() => void reread().then(setShown, () => {})} />
  );
}

beforeEach(() => {
  restoreAction.mockReset().mockResolvedValue({ dismissed: false, by: 'analyst', at: '2026-11-23T10:05:00Z' });
  dismissAction.mockReset().mockResolvedValue({ dismissed: true, by: 'analyst', at: '2026-11-23T10:06:00Z' });
});

afterEach(() => {
  cleanup();
  reread.mockReset();
});

describe('the head of the recommended actions after an Undo on a card', () => {
  it('counts the action of the Undo as soon as the server answers the read after the restore', async () => {
    reread.mockResolvedValue(inv([{ ...ESCALATE, waits: true }]));
    render(
      <MemoryRouter>
        <Page loaded={inv([{ ...ESCALATE, ...DISMISSED }])} />
      </MemoryRouter>,
    );
    expect(screen.getByText('Nothing waits on you.')).toBeInTheDocument();
    fireEvent.click(within(screen.getByTestId('action-card-0')).getByRole('button', { name: /Undo/ }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('INV-1', 0));
    await waitFor(() => expect(screen.getByText('1 action waits for you')).toBeInTheDocument());
    expect(screen.queryByText('Nothing waits on you.')).toBeNull();
    // One read for one restore.
    expect(reread).toHaveBeenCalledTimes(1);
    // The card and the head agree: the card offers its write again.
    expect(within(screen.getByTestId('action-card-0')).getByRole('button', { name: /Escalate to case/ })).toBeEnabled();
  });

  it('NEGATIVE CONTROL: counts no restored action that the server rules out', async () => {
    // The acknowledge of a false positive waits for no one, before and after
    // the dismissal (macro review 2026-11-17, m14). The head stays at 0.
    const ACK: RecommendedAction = { id: 'a0', title: 'Acknowledge detection', tag: 'ack', rationale: 'Benign.' };
    // The record of the read again states its own rationale, so the test
    // sees that the page shows it.
    reread.mockResolvedValue(inv([{ ...ACK, rationale: 'Benign, read again.', waits: false }], 'false_positive'));
    render(
      <MemoryRouter>
        <Page loaded={inv([{ ...ACK, ...DISMISSED }], 'false_positive')} />
      </MemoryRouter>,
    );
    fireEvent.click(within(screen.getByTestId('action-card-0')).getByRole('button', { name: /Undo/ }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledWith('INV-1', 0));
    await waitFor(() => expect(reread).toHaveBeenCalledTimes(1));
    await screen.findByText('Benign, read again.');
    // The restored acknowledge stays open and waits on no one (triage-f2).
    expect(screen.getByText('One optional step: acknowledge the alert in Security Onion.')).toBeInTheDocument();
    expect(screen.queryByText('1 action waits for you')).toBeNull();
  });

  it('NEGATIVE CONTROL: a Dismiss takes the action out of the head at once, with no read', async () => {
    render(
      <MemoryRouter>
        <Page loaded={inv([{ ...ESCALATE, waits: true }])} />
      </MemoryRouter>,
    );
    expect(screen.getByText('1 action waits for you')).toBeInTheDocument();
    const card = screen.getByTestId('action-card-0');
    fireEvent.click(within(card).getByRole('button', { name: /Dismiss/ }));
    await waitFor(() => expect(within(card).getByRole('button', { name: /Confirm dismiss/ })).toBeEnabled());
    fireEvent.click(within(card).getByRole('button', { name: /Confirm dismiss/ }));
    await within(card).findByTestId('action-dismissed');
    expect(screen.getByText('Nothing waits on you.')).toBeInTheDocument();
    expect(reread).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a restore that the server refuses reads nothing again', async () => {
    restoreAction.mockReset().mockRejectedValue(new Error('soc-ai did not store the change. Try again.'));
    render(
      <MemoryRouter>
        <Page loaded={inv([{ ...ESCALATE, ...DISMISSED }])} />
      </MemoryRouter>,
    );
    fireEvent.click(within(screen.getByTestId('action-card-0')).getByRole('button', { name: /Undo/ }));
    await waitFor(() => expect(restoreAction).toHaveBeenCalledTimes(1));
    await screen.findByText('soc-ai did not store the change. Try again.');
    expect(reread).not.toHaveBeenCalled();
    expect(screen.getByText('Nothing waits on you.')).toBeInTheDocument();
  });
});
