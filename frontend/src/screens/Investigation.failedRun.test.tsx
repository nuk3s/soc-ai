// A triage that died has to be clearable from the run itself.
//
// Production carried 188 runs in this state (status 'error', no verdict, no
// rationale, no report) over ten weeks. None was ever acknowledged, because
// there was nothing to acknowledge with: the Dismiss control lived only in the
// E1.2 fallback panel, which needs a report to mark, and these wrote none. A
// count that can never be worked down is a count the owner learns to ignore.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

const dismissInvestigationError = vi.hoisted(() => vi.fn());
const undoInvestigationErrorDismissal = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  dismissInvestigationError,
  undoInvestigationErrorDismissal,
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
}));

import { Investigation } from './Investigation';

const baseInv = (over: Partial<Inv>): Inv =>
  ({
    id: 'INV-DEAD',
    groupId: 'ev-dead',
    name: 'ET USER_AGENTS Steam HTTP Client User-Agent',
    kind: 'suricata',
    host: '192.0.2.10',
    ip: '198.51.100.7',
    verdict: 'untriaged',
    conf: 0,
    rationale: '',
    summary: [{ t: 'text', v: '' }],
    status: 'error',
    elapsedLabel: '10m 0s',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;

const page = (over: Partial<Inv> = {}) => (
  <MemoryRouter>
    <Investigation inv={baseInv(over)} layout="page" />
  </MemoryRouter>
);
const mount = (over: Partial<Inv> = {}) => render(page(over));

const DISMISSED = /Status does not count this investigation/i;
const undoButton = () => screen.queryByRole('button', { name: 'Undo the dismissal' });
const dismissButton = () => screen.queryByRole('button', { name: /^Dismiss/ });

beforeEach(() => {
  dismissInvestigationError.mockReset();
  dismissInvestigationError.mockResolvedValue({ ok: true });
  undoInvestigationErrorDismissal.mockReset();
  undoInvestigationErrorDismissal.mockResolvedValue({ ok: true });
});

describe('a run that died without a verdict', () => {
  it('offers Dismiss beside Investigate again', async () => {
    mount();
    fireEvent.click(screen.getByRole('button', { name: /^Dismiss/ }));
    await waitFor(() => expect(dismissInvestigationError).toHaveBeenCalledWith('INV-DEAD'));
    expect(await screen.findByText(/Status does not count this investigation/i)).toBeTruthy();
  });

  it('offers Undo on a run that a read shows dismissed', () => {
    mount({ errorDismissed: true });
    expect(screen.getByText(/Status does not count this investigation/i)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /^Dismiss/ })).toBeNull();
    expect(undoButton()).toBeEnabled();
    expect(screen.getByTestId('error-dismissed')).toHaveAttribute('role', 'note');
  });

  it('states in the title what the Dismiss does and that Undo takes it back', () => {
    mount();
    expect(dismissButton()).toHaveAttribute(
      'title',
      'Acknowledge the failed investigation. Status stops counting it. The bell stops showing it. ' +
        'The Investigations list keeps it under Handled. Undo removes the dismissal.',
    );
  });

  it('offers Undo after the Dismiss, and the Undo offers the Dismiss again', async () => {
    mount();
    fireEvent.click(dismissButton()!);
    expect(await screen.findByText(DISMISSED)).toBeTruthy();
    expect(dismissButton()).toBeNull();
    fireEvent.click(undoButton()!);
    await waitFor(() => expect(undoInvestigationErrorDismissal).toHaveBeenCalledWith('INV-DEAD'));
    await waitFor(() => expect(dismissButton()).toBeEnabled());
    expect(screen.queryByText(DISMISSED)).toBeNull();
    expect(undoButton()).toBeNull();
    expect(screen.getAllByRole('button', { name: /^Investigate again$/ }).length).toBeGreaterThan(0);
  });

  it('keeps the line and states why when the Undo fails', async () => {
    undoInvestigationErrorDismissal.mockRejectedValue(new Error('The grid is down.'));
    mount({ errorDismissed: true });
    fireEvent.click(undoButton()!);
    expect(await screen.findByText('The grid is down.')).toBeTruthy();
    await waitFor(() => expect(undoButton()).toBeEnabled());
    expect(screen.getByText(DISMISSED)).toBeTruthy();
    expect(dismissButton()).toBeNull();
  });

  it('states the store failure when a refusal carries no message', async () => {
    dismissInvestigationError.mockRejectedValue(new Error(''));
    mount();
    fireEvent.click(dismissButton()!);
    expect(await screen.findByText('soc-ai did not store the change. Try again.')).toBeTruthy();
    await waitFor(() => expect(dismissButton()).toBeEnabled());
  });

  it('shows the Undo in the Failed panel of a fallback', async () => {
    mount({ status: 'complete', verdict: 'needs_more_info', fallback: { hint: 'x' }, errorDismissed: true } as Partial<Inv>);
    const panel = screen.getByTestId('pipeline-error-panel');
    fireEvent.click(within(panel).getByRole('button', { name: 'Undo the dismissal' }));
    await waitFor(() => expect(within(panel).getByRole('button', { name: /^Dismiss/ })).toBeEnabled());
    expect(undoInvestigationErrorDismissal).toHaveBeenCalledWith('INV-DEAD');
  });

  // The page shows the change of this tab, else the value of the server. A
  // read of the same investigation with a stale value keeps the Undo of this
  // tab, and another investigation reads its own value.
  it('NEGATIVE CONTROL: a stale read keeps the Undo, and a new investigation reads its own value', async () => {
    const { rerender } = mount({ errorDismissed: true });
    fireEvent.click(undoButton()!);
    await waitFor(() => expect(dismissButton()).toBeEnabled());
    rerender(page({ errorDismissed: true }));
    expect(dismissButton()).toBeEnabled();
    expect(undoButton()).toBeNull();
    rerender(page({ id: 'INV-OTHER', errorDismissed: true }));
    await waitFor(() => expect(undoButton()).toBeEnabled());
    expect(dismissButton()).toBeNull();
  });

  // Negative control: the two benign terminal states carry no failure to clear.
  // A cancel was asked for and a restart orphan is re-huntable by design, so
  // offering an ack on either would invite the owner to file away a run that
  // never needed filing.
  it('offers no Dismiss on a cancelled or interrupted run', () => {
    const { unmount } = mount({ status: 'cancelled' });
    expect(screen.queryByRole('button', { name: /^Dismiss/ })).toBeNull();
    unmount();

    mount({ status: 'interrupted' });
    expect(screen.queryByRole('button', { name: /^Dismiss/ })).toBeNull();
  });

  it('offers no Undo on a cancelled or interrupted run with a stored dismissal', () => {
    const { unmount } = mount({ status: 'cancelled', errorDismissed: true });
    expect(undoButton()).toBeNull();
    expect(dismissButton()).toBeNull();
    unmount();

    mount({ status: 'interrupted', errorDismissed: true });
    expect(undoButton()).toBeNull();
    expect(dismissButton()).toBeNull();
  });

  it('offers no Dismiss on a run that reached a verdict', () => {
    mount({ status: 'complete', verdict: 'false_positive', conf: 0.9 });
    expect(screen.queryByRole('button', { name: /^Dismiss/ })).toBeNull();
  });

  it('offers no Undo on a run that reached a verdict with a stored dismissal', () => {
    mount({ status: 'complete', verdict: 'false_positive', conf: 0.9, errorDismissed: true });
    expect(undoButton()).toBeNull();
    expect(screen.queryByText(DISMISSED)).toBeNull();
  });
});
