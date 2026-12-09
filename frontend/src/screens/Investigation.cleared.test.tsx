// A clear from Needs you on the page of an investigation. The page states the
// one line of the server and keeps the verdict of the run. The control: an
// investigation with no clear shows no line. An investigation that waits in
// Needs you with no settled verdict offers "Close with no verdict", by the
// field of the server. Its line offers "Put back in Needs you" when the
// server states that the investigation then waits again (lab round
// 2026-11-22, EX4).
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
  getActionScope: vi.fn().mockResolvedValue(null),
  closeWithNoVerdict: vi.fn(),
  putBackInNeedsYou: vi.fn(),
}));

import { closeWithNoVerdict, putBackInNeedsYou } from '../lib/api';
import { Investigation } from './Investigation';

const LINE = 'Cleared from Needs you on 2026-11-16 by casey: Old work from before the new rules.';

const inv = (over: Partial<Inv> = {}): Inv =>
  ({
    id: 'INV-7',
    groupId: 'ev-7',
    name: 'ET POLICY Example rule',
    kind: 'suricata',
    host: '10.20.30.5',
    ip: '10.40.50.7',
    verdict: 'needs_more_info',
    conf: 0.5,
    rationale: 'The evidence does not decide the verdict.',
    summary: [{ t: 'text', v: 'The evidence does not decide the verdict.' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const mount = (i: Inv, onVerdictApplied = vi.fn()) => {
  render(
    <MemoryRouter>
      <Investigation inv={i} layout="page" onVerdictApplied={onVerdictApplied} />
    </MemoryRouter>,
  );
  return onVerdictApplied;
};

const CLOSED =
  'casey closed this item with no verdict at 2026-11-22 20:48 UTC. Reason: Old work. soc-ai wrote nothing to Security Onion.';

afterEach(() => {
  cleanup();
  vi.mocked(closeWithNoVerdict).mockReset();
  vi.mocked(putBackInNeedsYou).mockReset();
});

describe('a clear from Needs you', () => {
  it('states the line of the server', () => {
    mount(inv({ needsYouCleared: LINE, verdict: 'true_positive' }));
    expect(screen.getByTestId('needs-you-cleared').textContent).toBe(LINE);
    // NEGATIVE CONTROL: the clear of a true positive offers no Put back.
    expect(screen.queryByTestId('put-back-in-needs-you')).toBeNull();
  });

  it('closes an item with no verdict, with a reason, and reloads the page', async () => {
    vi.mocked(closeWithNoVerdict).mockResolvedValue({ needsYouCleared: CLOSED });
    const reload = mount(inv({ canCloseNoVerdict: true }));
    fireEvent.click(screen.getByRole('button', { name: 'Close with no verdict' }));
    const confirm = screen.getByTestId('close-no-verdict-confirm');
    expect(confirm).toHaveTextContent('This takes the investigation out of Needs you. The verdict stays as it is.');
    expect(confirm).toHaveTextContent('soc-ai writes nothing to Security Onion.');
    const press = within(confirm).getByRole('button', { name: 'Close with no verdict' });
    // NEGATIVE CONTROL: no reason, no request.
    expect(press).toBeDisabled();
    fireEvent.change(within(confirm).getByLabelText('Reason'), { target: { value: ' Old work. ' } });
    fireEvent.click(press);
    await waitFor(() => expect(reload).toHaveBeenCalled());
    expect(closeWithNoVerdict).toHaveBeenCalledWith('INV-7', 'Old work.');
  });

  it('offers Put back beside the line of a close', async () => {
    vi.mocked(putBackInNeedsYou).mockResolvedValue({ needsYouCleared: null });
    const reload = mount(inv({ needsYouCleared: CLOSED, canPutBack: true }));
    const note = screen.getByTestId('needs-you-cleared');
    expect(note).toHaveTextContent(CLOSED);
    // A closed item offers no second close.
    expect(screen.queryByRole('button', { name: 'Close with no verdict' })).toBeNull();
    const press = within(note).getByRole('button', { name: 'Put back in Needs you' });
    // The server sends the field only for an item that then waits again.
    expect(press).toHaveAttribute('title', 'The investigation waits on you again. soc-ai writes an audit record.');
    fireEvent.click(press);
    await waitFor(() => expect(reload).toHaveBeenCalled());
    expect(putBackInNeedsYou).toHaveBeenCalledWith('INV-7');
  });

  it('offers no Put back when the investigation does not wait again', () => {
    // NEGATIVE CONTROL: the verdict of the page does not decide. The route
    // refuses each of these, so the page offers no press that fails. The
    // first one has a newer investigation or a later verdict of the server,
    // the second one is inconclusive, and the third one holds the clear of a
    // true positive by the command, with an override to needs more info.
    for (const over of [
      { needsYouCleared: CLOSED },
      { needsYouCleared: CLOSED, verdict: 'inconclusive' },
      { needsYouCleared: LINE },
    ] as Partial<Inv>[]) {
      mount(inv({ ...over, canPutBack: false }));
      expect(screen.getByTestId('needs-you-cleared')).toHaveTextContent(over.needsYouCleared!);
      expect(screen.queryByTestId('put-back-in-needs-you')).toBeNull();
      cleanup();
    }
  });

  it('keeps the line of a close on a page with a later verdict', () => {
    const later = `${CLOSED} The verdict changed after this close.`;
    mount(inv({ needsYouCleared: later, verdict: 'true_positive', conf: 0.9, canPutBack: false }));
    expect(screen.getByTestId('needs-you-cleared').textContent).toBe(later);
    expect(screen.queryByTestId('put-back-in-needs-you')).toBeNull();
  });

  it('offers no close on a true positive', () => {
    // NEGATIVE CONTROL: a settled verdict has its own decisions.
    mount(inv({ verdict: 'true_positive', conf: 0.9 }));
    expect(screen.queryByRole('button', { name: 'Close with no verdict' })).toBeNull();
  });

  it('offers the close on an investigation that failed after its report', () => {
    // The queue reads no status. The investigation waits, so its page offers the close.
    mount(inv({ status: 'error', canCloseNoVerdict: true }));
    const card = screen.getByTestId('failed-run-card');
    expect(within(card).getByRole('button', { name: 'Close with no verdict' })).toBeInTheDocument();
  });

  it('offers no close on an investigation that does not wait', () => {
    // NEGATIVE CONTROL: the verdict and the status do not decide. A newer
    // investigation replaced the first one, the second one is inconclusive,
    // and the third one failed and was replaced. None is in Needs you.
    for (const over of [
      { supersededBy: 'INV-9' },
      { verdict: 'inconclusive' },
      { status: 'error', supersededBy: 'INV-9' },
    ] as Partial<Inv>[]) {
      mount(inv({ ...over, canCloseNoVerdict: false }));
      expect(screen.queryByRole('button', { name: 'Close with no verdict' })).toBeNull();
      cleanup();
    }
  });

  it('shows no line on an investigation with no clear', () => {
    mount(inv({ needsYouCleared: null }));
    expect(screen.queryByTestId('needs-you-cleared')).toBeNull();
  });
});
